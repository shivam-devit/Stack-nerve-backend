//! Shared integration-test harness: platform test database, manual clock, router calls,
//! onboarding and login helpers. Each test binary uses the subset it needs.
#![allow(dead_code, unused_imports)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use data_encoding::BASE32_NOPAD;
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use stacknerve::audit::activity::{self, ActivityCategory, ActivityResult, NewActivityEvent};
use stacknerve::audit::{PlatformAuditScope, chain};
use stacknerve::authorization::{Permission, ResourcePath};
use stacknerve::clock::{Clock, ManualClock};
use stacknerve::config::{Config, ConfigProfile};
use stacknerve::db::{self, DbScope, PoolPurpose};
use stacknerve::identity::bootstrap::{self, BootstrapAdminError};
use stacknerve::identity::session;
use stacknerve::security::password::PasswordHasher;
use stacknerve::security::totp;
use stacknerve::state::AppState;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration as StdDuration, Instant};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use tracing_subscriber::layer::{Context, SubscriberExt};
use uuid::Uuid;

pub const PERMANENT_PASSWORD: &str = "correct horse battery staple 42";

// ------------------------------------------------------------------ harness

pub fn config(profile: ConfigProfile) -> Config {
    let vars: HashMap<String, String> = match dotenvy::dotenv_iter() {
        Ok(iter) => iter.filter_map(Result::ok).collect(),
        Err(_) => HashMap::new(),
    };
    let get = |key: &str| std::env::var(key).ok().or_else(|| vars.get(key).cloned());
    let test_db: String =
        get("DATABASE_TEST_NAME").expect("DATABASE_TEST_NAME must be set in .env");
    assert_ne!(
        Some(test_db.clone()),
        get("DATABASE_NAME"),
        "tests must not use the development database"
    );
    Config::from_lookup(profile, |key| {
        if key == "DATABASE_NAME" {
            Some(test_db.clone())
        } else {
            get(key)
        }
    })
    .expect("valid configuration for the test database")
}

pub struct Env {
    pub state: AppState,
    pub clock: Arc<ManualClock>,
    pub owner: PgPool,
    pub ip: IpAddr,
}

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub session: String,
    pub csrf: String,
}

pub struct Onboarded {
    pub secret: Vec<u8>,
    pub recovery_codes: Vec<String>,
}

impl Env {
    pub async fn new() -> Self {
        // Server-side errors are printed with the failing test's output (captured by libtest).
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_env_filter("warn")
            .try_init();
        let api = config(ConfigProfile::Api);
        let owner_config = config(ConfigProfile::Migrator);
        let pool = db::create_lazy_pool(&api.database, PoolPurpose::Api);
        let owner = db::create_lazy_pool(&owner_config.database, PoolPurpose::Migrations);
        db::run_migrations(&owner)
            .await
            .expect("test database migrations");
        let clock = Arc::new(ManualClock::new(OffsetDateTime::now_utc()));
        let state = AppState::new(
            pool,
            StdDuration::from_secs(5),
            api.security.as_ref().unwrap(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .unwrap();
        // A distinct loopback address per test keeps per-address throttling independent.
        let n: [u8; 16] = stacknerve::security::token::random_bytes().unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(127, n[0], n[1], n[2].max(1)));
        Self {
            state,
            clock,
            owner,
            ip,
        }
    }

    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    pub fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    pub fn router(&self, ip: IpAddr) -> Router {
        stacknerve::http::router(self.state.clone())
            .layer(MockConnectInfo(SocketAddr::new(ip, 40_000)))
    }

    pub async fn call_from(
        &self,
        ip: IpAddr,
        method: Method,
        path: &str,
        body: Option<Value>,
        client: Option<&Client>,
        idempotency: Option<&str>,
    ) -> Resp {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(c) = client {
            builder = builder
                .header(
                    header::COOKIE,
                    format!("sn_session={}; sn_csrf={}", c.session, c.csrf),
                )
                .header("x-csrf-token", &c.csrf);
        }
        if let Some(key) = idempotency {
            builder = builder.header("idempotency-key", key);
        }
        let request = match body {
            Some(b) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let response = self.router(ip).oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        Resp {
            status,
            headers,
            body,
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        client: Option<&Client>,
    ) -> Resp {
        self.call_from(self.ip, method, path, body, client, None)
            .await
    }

    pub fn code(&self, secret: &[u8]) -> String {
        totp::code_for_step(secret, totp::step_at(self.now().unix_timestamp())).unwrap()
    }

    /// Complete onboarding (temporary password -> TOTP -> permanent password).
    pub async fn onboard(&self, username: &str, temporary: &str) -> Onboarded {
        let r = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({"username": username, "password": temporary})),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert_eq!(r.body["next_step"], "totp_enrollment");
        let flow = r.body["flow_token"].as_str().unwrap().to_owned();
        let enrolled = self.enroll(&flow).await;
        let r = self
            .call(
                Method::POST,
                "/api/v1/auth/enrollment/password",
                Some(json!({"flow_token": flow, "new_password": PERMANENT_PASSWORD, "confirm_password": PERMANENT_PASSWORD})),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert_eq!(r.body["next_step"], "login");
        enrolled
    }

    /// Start + verify TOTP enrollment on a flow; returns the secret and recovery codes.
    pub async fn enroll(&self, flow: &str) -> Onboarded {
        let r = self
            .call(
                Method::POST,
                "/api/v1/auth/enrollment/totp",
                Some(json!({"flow_token": flow})),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert!(r.body["qr_svg"].as_str().unwrap().contains("<svg"));
        assert!(
            r.body["otpauth_uri"]
                .as_str()
                .unwrap()
                .starts_with("otpauth://totp/StackNerve:")
        );
        let secret = BASE32_NOPAD
            .decode(r.body["secret"].as_str().unwrap().as_bytes())
            .unwrap();
        let recovery_codes: Vec<String> = r.body["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(recovery_codes.len(), 10);
        let code = self.code(&secret);
        let r = self
            .call(
                Method::POST,
                "/api/v1/auth/enrollment/totp/verify",
                Some(json!({"flow_token": flow, "code": code})),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        Onboarded {
            secret,
            recovery_codes,
        }
    }

    pub async fn password_step(&self, ip: IpAddr, username: &str, password: &str) -> Resp {
        self.call_from(
            ip,
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username": username, "password": password})),
            None,
            None,
        )
        .await
    }

    /// Full login. Advances the clock one TOTP step first so a fresh code is used.
    pub async fn login_from(
        &self,
        ip: IpAddr,
        username: &str,
        secret: &[u8],
    ) -> Result<Client, Resp> {
        self.advance(Duration::seconds(31));
        let r = self.password_step(ip, username, PERMANENT_PASSWORD).await;
        if r.status != StatusCode::OK {
            return Err(r);
        }
        assert_eq!(r.body["next_step"], "totp");
        let flow = r.body["flow_token"].as_str().unwrap().to_owned();
        let r = self
            .call_from(
                ip,
                Method::POST,
                "/api/v1/auth/login/totp",
                Some(json!({"flow_token": flow, "code": self.code(secret)})),
                None,
                None,
            )
            .await;
        if r.status != StatusCode::OK {
            return Err(r);
        }
        Ok(client_from(&r))
    }

    pub async fn login(&self, username: &str, secret: &[u8]) -> Client {
        self.login_from(self.ip, username, secret)
            .await
            .expect("login")
    }

    /// A Super Admin created directly with the owner role (the one-time bootstrap command
    /// itself is covered by `super_admin_bootstrap_is_one_time`), then onboarded via the API.
    pub async fn super_admin(&self) -> (Client, String) {
        let username = unique("sa");
        let temporary = "Temporary-Password-For-Tests-1";
        let hash = PasswordHasher::new(1)
            .unwrap()
            .hash(&SecretString::from(temporary))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO users (id, organization_id, username, display_name, role, status, temp_password_hash, \
               temp_password_expires_at, created_at, updated_at) \
             VALUES ($1, NULL, $2, 'Test Super Admin', 'PLATFORM_SUPER_ADMIN', 'pending_activation', $3, $4, $5, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(&username)
        .bind(&hash)
        .bind(self.now() + Duration::hours(24))
        .bind(self.now())
        .execute(&self.owner)
        .await
        .unwrap();
        let enrolled = self.onboard(&username, temporary).await;
        (self.login(&username, &enrolled.secret).await, username)
    }

    /// Create an organization; returns (organization id, admin client, admin user id).
    pub async fn organization(&self, sa: &Client) -> (Uuid, Client, Uuid) {
        let admin = unique("adm");
        let r = self
            .call_from(
                self.ip,
                Method::POST,
                "/api/v1/platform/organizations",
                Some(json!({"slug": unique("org"), "name": "Test Org", "initial_admin": {"username": admin, "display_name": "Org Admin"}})),
                Some(sa),
                Some(&unique("idem")),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let org: Uuid = r.body["organization"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let admin_id: Uuid = r.body["initial_admin"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let temporary = r.body["credential"]["temporary_password"]
            .as_str()
            .unwrap()
            .to_owned();
        let enrolled = self.onboard(&admin, &temporary).await;
        (org, self.login(&admin, &enrolled.secret).await, admin_id)
    }

    /// Create and onboard a member; returns (user id, username, secret).
    pub async fn member(&self, admin: &Client, role: &str) -> (Uuid, String, Vec<u8>) {
        let username = unique("dev");
        let r = self
            .call_from(
                self.ip,
                Method::POST,
                "/api/v1/organization/members",
                Some(json!({"username": username, "display_name": "Member", "role": role})),
                Some(admin),
                Some(&unique("idem")),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let id: Uuid = r.body["member"]["id"].as_str().unwrap().parse().unwrap();
        let temporary = r.body["credential"]["temporary_password"]
            .as_str()
            .unwrap()
            .to_owned();
        let enrolled = self.onboard(&username, &temporary).await;
        (id, username, enrolled.secret)
    }

    pub async fn audit_actions(&self, org: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT action FROM audit_security_events WHERE organization_id = $1 ORDER BY seq",
        )
        .bind(org)
        .fetch_all(&self.owner)
        .await
        .unwrap()
    }
}

pub fn client_from(r: &Resp) -> Client {
    let mut session = None;
    let mut csrf = None;
    for value in r.headers.get_all(header::SET_COOKIE) {
        let value = value.to_str().unwrap();
        assert!(value.contains("SameSite=Strict"));
        let (pair, _) = value.split_once(';').unwrap();
        let (name, token) = pair.split_once('=').unwrap();
        match name {
            "sn_session" => {
                assert!(
                    value.contains("HttpOnly"),
                    "session cookie must be HttpOnly"
                );
                session = Some(token.to_owned());
            }
            "sn_csrf" => csrf = Some(token.to_owned()),
            _ => {}
        }
    }
    let csrf = csrf.unwrap();
    assert_eq!(r.body["csrf_token"], csrf.as_str());
    Client {
        session: session.unwrap(),
        csrf,
    }
}

pub fn unique(prefix: &str) -> String {
    let bytes: [u8; 6] = stacknerve::security::token::random_bytes().unwrap();
    format!("{prefix}{}", data_encoding::HEXLOWER.encode(&bytes))
}

pub fn uuid(v: &Value) -> Uuid {
    v.as_str().unwrap().parse().unwrap()
}
