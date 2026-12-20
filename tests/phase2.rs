//! Phase 2 integration tests: identity, sessions, organizations, RBAC and audit.
//!
//! They run against the dedicated test database named by `DATABASE_TEST_NAME` in `.env`
//! (same server and roles as development; never the development database). Time-dependent
//! rules use a manual clock. Run with:
//!
//!     cargo test --test phase2 -- --ignored --test-threads=1

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration as StdDuration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use data_encoding::BASE32_NOPAD;
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use tracing_subscriber::layer::{Context, SubscriberExt};
use uuid::Uuid;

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

const PERMANENT_PASSWORD: &str = "correct horse battery staple 42";

// ------------------------------------------------------------------ harness

fn config(profile: ConfigProfile) -> Config {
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

struct Env {
    state: AppState,
    clock: Arc<ManualClock>,
    owner: PgPool,
    ip: IpAddr,
}

#[derive(Debug)]
struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
}

#[derive(Debug, Clone)]
struct Client {
    session: String,
    csrf: String,
}

struct Onboarded {
    secret: Vec<u8>,
    recovery_codes: Vec<String>,
}

impl Env {
    async fn new() -> Self {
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

    fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    fn router(&self, ip: IpAddr) -> Router {
        stacknerve::http::router(self.state.clone())
            .layer(MockConnectInfo(SocketAddr::new(ip, 40_000)))
    }

    async fn call_from(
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

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        client: Option<&Client>,
    ) -> Resp {
        self.call_from(self.ip, method, path, body, client, None)
            .await
    }

    fn code(&self, secret: &[u8]) -> String {
        totp::code_for_step(secret, totp::step_at(self.now().unix_timestamp())).unwrap()
    }

    /// Complete onboarding (temporary password -> TOTP -> permanent password).
    async fn onboard(&self, username: &str, temporary: &str) -> Onboarded {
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
    async fn enroll(&self, flow: &str) -> Onboarded {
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

    async fn password_step(&self, ip: IpAddr, username: &str, password: &str) -> Resp {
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
    async fn login_from(&self, ip: IpAddr, username: &str, secret: &[u8]) -> Result<Client, Resp> {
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

    async fn login(&self, username: &str, secret: &[u8]) -> Client {
        self.login_from(self.ip, username, secret)
            .await
            .expect("login")
    }

    /// A Super Admin created directly with the owner role (the one-time bootstrap command
    /// itself is covered by `super_admin_bootstrap_is_one_time`), then onboarded via the API.
    async fn super_admin(&self) -> (Client, String) {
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
    async fn organization(&self, sa: &Client) -> (Uuid, Client, Uuid) {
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
    async fn member(&self, admin: &Client, role: &str) -> (Uuid, String, Vec<u8>) {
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

    async fn audit_actions(&self, org: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT action FROM audit_security_events WHERE organization_id = $1 ORDER BY seq",
        )
        .bind(org)
        .fetch_all(&self.owner)
        .await
        .unwrap()
    }
}

fn client_from(r: &Resp) -> Client {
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

fn unique(prefix: &str) -> String {
    let bytes: [u8; 6] = stacknerve::security::token::random_bytes().unwrap();
    format!("{prefix}{}", data_encoding::HEXLOWER.encode(&bytes))
}

fn uuid(v: &Value) -> Uuid {
    v.as_str().unwrap().parse().unwrap()
}

// ------------------------------------------------------------------ bootstrap

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn super_admin_bootstrap_is_one_time() {
    let env = Env::new().await;
    // Reset bootstrap state of the TEST database only (owner role, trigger bypass).
    let mut tx = env.owner.begin().await.unwrap();
    for sql in [
        "ALTER TABLE platform_bootstrap DISABLE TRIGGER platform_bootstrap_append_only",
        "DELETE FROM platform_bootstrap",
        "ALTER TABLE platform_bootstrap ENABLE TRIGGER platform_bootstrap_append_only",
    ] {
        sqlx::query(sql).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();

    let hasher = PasswordHasher::new(1).unwrap();
    let username = unique("root");
    let first = bootstrap::bootstrap_super_admin(
        &env.owner,
        &hasher,
        env.clock.as_ref(),
        &username,
        "Platform Owner",
    )
    .await
    .unwrap();
    assert!(format!("{first:?}").contains("REDACTED"));
    let again = bootstrap::bootstrap_super_admin(
        &env.owner,
        &hasher,
        env.clock.as_ref(),
        &unique("x"),
        "X",
    )
    .await;
    assert!(matches!(
        again,
        Err(BootstrapAdminError::AlreadyBootstrapped)
    ));

    // Reissue is allowed while not activated and invalidates the previous password.
    let reissued =
        bootstrap::reissue_super_admin_credential(&env.owner, &hasher, env.clock.as_ref())
            .await
            .unwrap();
    use secrecy::ExposeSecret;
    let old = first.temporary_password.expose_secret().to_owned();
    let r = env.password_step(env.ip, &username, &old).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let enrolled = env
        .onboard(&username, reissued.temporary_password.expose_secret())
        .await;
    let sa = env.login(&username, &enrolled.secret).await;
    let r = env
        .call(Method::GET, "/api/v1/auth/session", None, Some(&sa))
        .await;
    assert_eq!(r.body["user"]["role"], "PLATFORM_SUPER_ADMIN");
    let after =
        bootstrap::reissue_super_admin_credential(&env.owner, &hasher, env.clock.as_ref()).await;
    assert!(matches!(after, Err(BootstrapAdminError::AlreadyActivated)));

    // The runtime role can neither touch bootstrap state nor create platform users.
    let denied = sqlx::query("SELECT count(*) FROM platform_bootstrap")
        .execute(&env.state.db)
        .await;
    assert!(
        denied.is_err(),
        "runtime role must not read bootstrap state"
    );
    let mut tx = db::begin(&env.state.db, DbScope::anonymous())
        .await
        .unwrap();
    let id = Uuid::now_v7();
    let forged = sqlx::query(
        "INSERT INTO users (id, organization_id, username, display_name, role, status, created_at, updated_at) \
         VALUES ($1, NULL, $2, 'x', 'PLATFORM_SUPER_ADMIN', 'pending_activation', now(), now())",
    )
    .bind(id)
    .bind(unique("forge"))
    .execute(&mut *tx)
    .await;
    assert!(
        forged.is_err(),
        "runtime role must not create platform users"
    );

    let platform: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_security_events WHERE stream_id = '00000000-0000-0000-0000-000000000000' \
           AND target_id = $1 ORDER BY seq",
    )
    .bind(first.user_id)
    .fetch_all(&env.owner)
    .await
    .unwrap();
    for expected in [
        "platform.bootstrap.completed",
        "platform.bootstrap.credential_reissued",
        "user.activated",
        "auth.login.succeeded",
    ] {
        assert!(
            platform.iter().any(|a| a == expected),
            "missing {expected} in {platform:?}"
        );
    }
}

// ------------------------------------------------------------------ authentication

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn password_then_totp_login_with_generic_errors() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    let (_, dev, secret) = env.member(&admin, "DEVELOPER").await;

    let wrong = env.password_step(env.ip, &dev, "wrong password here").await;
    let unknown = env
        .password_step(env.ip, &unique("nobody"), "wrong password here")
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        wrong.body, unknown.body,
        "unknown user and wrong password must be indistinguishable"
    );
    assert_eq!(wrong.body["code"], "invalid_credentials");
    assert_eq!(
        wrong.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );

    // No session before the second factor. (Next TOTP step: the enrollment code was just used.)
    env.advance(Duration::seconds(31));
    let r = env.password_step(env.ip, &dev, PERMANENT_PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get(header::SET_COOKIE).is_none());
    let flow = r.body["flow_token"].as_str().unwrap().to_owned();
    let bad = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "code": "000000"})),
            None,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let ok = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "code": env.code(&secret)})),
            None,
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.body);
    assert_eq!(ok.headers[header::CACHE_CONTROL], "no-store");
    let client = client_from(&ok);
    let me = env
        .call(Method::GET, "/api/v1/auth/session", None, Some(&client))
        .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["user"]["username"], dev.as_str());
    assert_eq!(
        me.body["permissions"],
        json!([]),
        "developer has no permissions by default"
    );

    // Flow tokens are single use.
    let reuse = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "code": env.code(&secret)})),
            None,
        )
        .await;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED);

    // Unsafe methods require the CSRF header.
    let mut forged = client.clone();
    forged.csrf = "not-the-token".into();
    let r = env
        .call(Method::POST, "/api/v1/auth/logout", None, Some(&forged))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["code"], "csrf_failed");

    let actions = env.audit_actions(org).await;
    for expected in [
        "auth.login.failed",
        "auth.login.password_verified",
        "auth.totp.verification_failed",
        "auth.login.succeeded",
        "session.created",
    ] {
        assert!(actions.iter().any(|a| a == expected), "missing {expected}");
    }
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn totp_codes_cannot_be_replayed_and_recovery_codes_are_one_time() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    let username = unique("dev");
    let r = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/organization/members",
            Some(json!({"username": username, "display_name": "D", "role": "DEVELOPER"})),
            Some(&admin),
            Some(&unique("idem")),
        )
        .await;
    let temporary = r.body["credential"]["temporary_password"]
        .as_str()
        .unwrap()
        .to_owned();
    let enrolled = env.onboard(&username, &temporary).await;

    env.login(&username, &enrolled.secret).await;
    // Same clock step, same code: rejected as replay.
    let r = env
        .password_step(env.ip, &username, PERMANENT_PASSWORD)
        .await;
    let flow = r.body["flow_token"].as_str().unwrap().to_owned();
    let replay = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "code": env.code(&enrolled.secret)})),
            None,
        )
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert!(
        env.audit_actions(org)
            .await
            .iter()
            .any(|a| a == "auth.totp.replay_rejected")
    );

    // Recovery code: works once.
    let code = &enrolled.recovery_codes[0];
    let r = env
        .password_step(env.ip, &username, PERMANENT_PASSWORD)
        .await;
    let flow = r.body["flow_token"].as_str().unwrap().to_owned();
    let ok = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "recovery_code": code.to_lowercase()})),
            None,
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.body);
    let r = env
        .password_step(env.ip, &username, PERMANENT_PASSWORD)
        .await;
    let flow = r.body["flow_token"].as_str().unwrap().to_owned();
    let again = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "recovery_code": code})),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);

    // Five failed codes invalidate the flow.
    let r = env
        .password_step(env.ip, &username, PERMANENT_PASSWORD)
        .await;
    let flow = r.body["flow_token"].as_str().unwrap().to_owned();
    for _ in 0..5 {
        env.call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "code": "111111"})),
            None,
        )
        .await;
    }
    env.advance(Duration::seconds(31));
    let locked = env
        .call(
            Method::POST,
            "/api/v1/auth/login/totp",
            Some(json!({"flow_token": flow, "code": env.code(&enrolled.secret)})),
            None,
        )
        .await;
    assert_eq!(locked.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn temporary_credentials_are_single_use_time_limited_and_mfa_is_mandatory() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (_, admin, _) = env.organization(&sa).await;
    let create = |name: String| {
        let env = &env;
        let admin = &admin;
        async move {
            let r = env
                .call_from(
                    env.ip,
                    Method::POST,
                    "/api/v1/organization/members",
                    Some(json!({"username": name, "display_name": "D", "role": "DEVELOPER"})),
                    Some(admin),
                    Some(&unique("idem")),
                )
                .await;
            (
                uuid(&r.body["member"]["id"]),
                r.body["credential"]["temporary_password"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        }
    };

    // Single use: the first successful use consumes it, even if onboarding is abandoned.
    let name = unique("dev");
    let (id, temporary) = create(name.clone()).await;
    let first = env.password_step(env.ip, &name, &temporary).await;
    assert_eq!(first.body["next_step"], "totp_enrollment");
    let flow = first.body["flow_token"].as_str().unwrap().to_owned();
    let second = env.password_step(env.ip, &name, &temporary).await;
    assert_eq!(second.status, StatusCode::UNAUTHORIZED);

    // No account access before MFA: password cannot be set before TOTP is verified,
    // and the account stays pending (no session possible).
    let early = env
        .call(Method::POST, "/api/v1/auth/enrollment/password",
            Some(json!({"flow_token": flow, "new_password": PERMANENT_PASSWORD, "confirm_password": PERMANENT_PASSWORD})), None)
        .await;
    assert_eq!(early.status, StatusCode::UNAUTHORIZED);
    let status: String = sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&env.owner)
        .await
        .unwrap();
    assert_eq!(status, "pending_activation");

    // Password policy on the permanent password.
    env.enroll(&flow).await;
    let weak = env
        .call(Method::POST, "/api/v1/auth/enrollment/password",
            Some(json!({"flow_token": flow, "new_password": format!("{name}-long-enough"), "confirm_password": "different value!!"})), None)
        .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    let fields: HashSet<&str> = weak.body["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert!(
        fields.contains("new_password") && fields.contains("confirm_password"),
        "{fields:?}"
    );

    // Time limited: expired temporary passwords are rejected.
    let name = unique("dev");
    let (_, temporary) = create(name.clone()).await;
    env.advance(Duration::hours(25));
    let expired = env.password_step(env.ip, &name, &temporary).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
}

// ------------------------------------------------------------------ sessions

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn sessions_expire_after_120_minutes_absolute_and_30_minutes_idle() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    let (_, dev, secret) = env.member(&admin, "DEVELOPER").await;

    // Active use every 25 minutes cannot extend beyond 120 minutes.
    let client = env.login(&dev, &secret).await;
    for _ in 0..4 {
        env.advance(Duration::minutes(25));
        let r = env
            .call(Method::GET, "/api/v1/auth/session", None, Some(&client))
            .await;
        assert_eq!(r.status, StatusCode::OK);
    }
    env.advance(Duration::minutes(19)); // 119 minutes
    assert_eq!(
        env.call(Method::GET, "/api/v1/auth/session", None, Some(&client))
            .await
            .status,
        StatusCode::OK
    );
    env.advance(Duration::minutes(2)); // 121 minutes
    let r = env
        .call(Method::GET, "/api/v1/auth/session", None, Some(&client))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["code"], "unauthenticated");

    // Idle: 29 minutes ok, then 31 minutes of inactivity ends the session.
    let client = env.login(&dev, &secret).await;
    env.advance(Duration::minutes(29));
    assert_eq!(
        env.call(Method::GET, "/api/v1/auth/session", None, Some(&client))
            .await
            .status,
        StatusCode::OK
    );
    env.advance(Duration::minutes(31));
    assert_eq!(
        env.call(Method::GET, "/api/v1/auth/session", None, Some(&client))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // Going back in time cannot revive it (revocation is recorded).
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT revoke_reason FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = $1 ORDER BY s.created_at",
    )
    .bind(&dev)
    .fetch_all(&env.owner)
    .await
    .unwrap();
    assert_eq!(reasons, vec!["expired", "idle_timeout"]);
    assert_eq!(
        env.audit_actions(org)
            .await
            .iter()
            .filter(|a| *a == "session.expired")
            .count(),
        2
    );

    // Logout revokes immediately and clears cookies.
    let client = env.login(&dev, &secret).await;
    let r = env
        .call(Method::POST, "/api/v1/auth/logout", None, Some(&client))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(
        r.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .all(|v| v.to_str().unwrap().contains("Max-Age=0"))
    );
    assert_eq!(
        env.call(Method::GET, "/api/v1/auth/session", None, Some(&client))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn fourth_session_revokes_the_oldest() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (_, admin, _) = env.organization(&sa).await;
    let (_, dev, secret) = env.member(&admin, "DEVELOPER").await;
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(env.login(&dev, &secret).await);
    }
    let oldest = env
        .call(Method::GET, "/api/v1/auth/session", None, Some(&clients[0]))
        .await;
    assert_eq!(oldest.status, StatusCode::UNAUTHORIZED);
    for client in &clients[1..] {
        assert_eq!(
            env.call(Method::GET, "/api/v1/auth/session", None, Some(client))
                .await
                .status,
            StatusCode::OK
        );
    }
    let list = env
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            None,
            Some(&clients[3]),
        )
        .await;
    assert_eq!(list.body["items"].as_array().unwrap().len(), 3);
    // Revoke another own session.
    let other = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == false)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = env
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{other}"),
            None,
            Some(&clients[3]),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let list = env
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            None,
            Some(&clients[3]),
        )
        .await;
    assert_eq!(list.body["items"].as_array().unwrap().len(), 2);
}

// ------------------------------------------------------------------ IP allowlist

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn ip_allowlist_is_enforced_at_login_and_on_every_request() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, admin_id) = env.organization(&sa).await;
    let (dev_id, dev, secret) = env.member(&admin, "DEVELOPER").await;
    let office: IpAddr = "10.20.30.40".parse().unwrap();
    let elsewhere: IpAddr = "192.0.2.10".parse().unwrap();

    let session_elsewhere = env.login_from(elsewhere, &dev, &secret).await.unwrap();
    let path = format!("/api/v1/organization/members/{dev_id}/ip-allowlist");
    let r = env
        .call(
            Method::PUT,
            &path,
            Some(json!({"entries": ["10.20.0.0/16", "10.20.30.40", "bogus"]})),
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = env
        .call(
            Method::PUT,
            &path,
            Some(json!({"entries": ["10.20.0.0/16", "2001:db8::/32"]})),
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["entries"], json!(["10.20.0.0/16", "2001:db8::/32"]));

    // Existing session from a non-allowed address is rejected on the next request.
    let r = env
        .call_from(
            elsewhere,
            Method::GET,
            "/api/v1/auth/session",
            None,
            Some(&session_elsewhere),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["code"], "ip_not_allowed");
    // Login from outside is refused generically; from inside it works.
    assert!(env.login_from(elsewhere, &dev, &secret).await.is_err());
    let inside = env.login_from(office, &dev, &secret).await.unwrap();
    assert_eq!(
        env.call_from(
            office,
            Method::GET,
            "/api/v1/auth/session",
            None,
            Some(&inside),
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    // Forwarded headers from an untrusted peer are ignored.
    let mut req = Request::get("/api/v1/auth/session")
        .header(header::COOKIE, format!("sn_session={}", inside.session))
        .header("x-forwarded-for", office.to_string())
        .body(Body::empty())
        .unwrap();
    req.headers_mut()
        .insert("x-real-ip", office.to_string().parse().unwrap());
    let spoofed = env.router(elsewhere).oneshot(req).await.unwrap();
    assert_eq!(spoofed.status(), StatusCode::FORBIDDEN);

    // An admin cannot lock out its own current address.
    let own = format!("/api/v1/organization/members/{admin_id}/ip-allowlist");
    let r = env
        .call(
            Method::PUT,
            &own,
            Some(json!({"entries": ["203.0.113.0/24"]})),
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    let actions = env.audit_actions(org).await;
    assert!(actions.iter().any(|a| a == "ip_allowlist.changed"));
    assert!(actions.iter().any(|a| a == "auth.ip.denied"));
}

// ------------------------------------------------------------------ organizations & roles

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn organization_isolation_prevents_cross_organization_access() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (_, admin_a, _) = env.organization(&sa).await;
    let (org_b, admin_b, _) = env.organization(&sa).await;
    let (dev_b, _, _) = env.member(&admin_b, "DEVELOPER").await;

    for (method, path, body) in [
        (
            Method::GET,
            format!("/api/v1/organization/members/{dev_b}"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev_b}/suspend"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev_b}/promote"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/organization/members/{dev_b}/grants"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/organization/members/{dev_b}/ip-allowlist"),
            None,
        ),
        (
            Method::PUT,
            format!("/api/v1/organization/members/{dev_b}/ip-allowlist"),
            Some(json!({"entries": []})),
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev_b}/totp-reset"),
            None,
        ),
    ] {
        let r = env.call(method.clone(), &path, body, Some(&admin_a)).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{method} {path} must not reach another organization"
        );
    }
    // Member lists contain only the caller's organization.
    let r = env
        .call(
            Method::GET,
            "/api/v1/organization/members",
            None,
            Some(&admin_a),
        )
        .await;
    assert!(
        r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| uuid(&m["id"]) != dev_b)
    );
    // Organization audit is pinned to the caller's organization.
    let r = env
        .call(
            Method::GET,
            "/api/v1/organization/audit/security-events?limit=100",
            None,
            Some(&admin_a),
        )
        .await;
    assert!(
        r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| uuid(&e["organization_id"]) != org_b)
    );
    let r = env
        .call(
            Method::GET,
            &format!("/api/v1/organization/audit/security-events?organization_id={org_b}"),
            None,
            Some(&admin_a),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Database layer: even a raw query in A's scope cannot see B's rows (RLS).
    let mut tx = db::begin(
        &env.state.db,
        DbScope::tenant(Uuid::now_v7(), Some(Uuid::now_v7())),
    )
    .await
    .unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE organization_id = $1")
        .bind(org_b)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, 0);
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn super_admin_organization_access_is_read_only() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    let (dev, _, _) = env.member(&admin, "DEVELOPER").await;

    let r = env
        .call(
            Method::GET,
            &format!("/api/v1/platform/organizations/{org}/users"),
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["items"].as_array().unwrap().len(), 2);
    let member = &r.body["items"][1];
    for forbidden in [
        "password_hash",
        "temp_password_hash",
        "totp_secret_ciphertext",
    ] {
        assert!(member.get(forbidden).is_none());
    }
    let r = env
        .call(
            Method::GET,
            &format!("/api/v1/platform/organizations/{org}"),
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.body["member_count"], 2);
    assert_eq!(r.body["active_admin_count"], 1);
    let r = env
        .call(
            Method::GET,
            "/api/v1/platform/organizations?limit=1",
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["next_cursor"].is_string());

    // No management capability over organization members, grants or credentials.
    let idem = unique("idem");
    for (method, path, body) in [
        (
            Method::POST,
            "/api/v1/organization/members".to_owned(),
            Some(json!({"username": unique("x"), "display_name": "x", "role": "DEVELOPER"})),
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev}/suspend"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev}/temporary-password"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev}/totp-reset"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/organization/members/{dev}/grants"),
            Some(json!({"bundle": "DATABASE_READ", "scope": {"type": "organization"}})),
        ),
        (
            Method::GET,
            format!("/api/v1/organization/members/{dev}"),
            None,
        ),
        (
            Method::GET,
            "/api/v1/organization/audit/security-events".to_owned(),
            None,
        ),
    ] {
        let r = env
            .call_from(env.ip, method.clone(), &path, body, Some(&sa), Some(&idem))
            .await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "super admin must not {method} {path}"
        );
    }

    // The read-only view runs in a READ ONLY transaction: writes fail at the database.
    let mut tx = db::begin(
        &env.state.db,
        DbScope::tenant_read_only(Uuid::now_v7(), org),
    )
    .await
    .unwrap();
    let write = sqlx::query("UPDATE users SET display_name = 'x' WHERE organization_id = $1")
        .bind(org)
        .execute(&mut *tx)
        .await;
    assert_eq!(
        write
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("25006")
    );

    // Other roles cannot use platform endpoints.
    let r = env
        .call(
            Method::GET,
            "/api/v1/platform/organizations",
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn organization_admin_manages_members_with_idempotency() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    let key = unique("idem");
    let username = unique("dev");
    let body = json!({"username": username, "display_name": "Dev", "role": "DEVELOPER"});
    let missing = env
        .call(
            Method::POST,
            "/api/v1/organization/members",
            Some(body.clone()),
            Some(&admin),
        )
        .await;
    assert_eq!(missing.status, StatusCode::PRECONDITION_REQUIRED);
    let created = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/organization/members",
            Some(body.clone()),
            Some(&admin),
            Some(&key),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.headers[header::CACHE_CONTROL], "no-store");
    let id = uuid(&created.body["member"]["id"]);
    let temporary = created.body["credential"]["temporary_password"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(temporary.len(), 20);
    let replay = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/organization/members",
            Some(body),
            Some(&admin),
            Some(&key),
        )
        .await;
    assert_eq!(replay.status, StatusCode::CONFLICT);
    assert_eq!(replay.body["code"], "idempotent_request_already_processed");
    assert_eq!(uuid(&replay.body["resource_id"]), id);
    assert!(
        replay.body.get("credential").is_none(),
        "secrets are never replayed"
    );
    let reused = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/organization/members",
            Some(json!({"username": unique("dev"), "display_name": "Other", "role": "DEVELOPER"})),
            Some(&admin),
            Some(&key),
        )
        .await;
    assert_eq!(reused.body["code"], "idempotency_key_reused");
    let taken = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/organization/members",
            Some(json!({"username": username, "display_name": "Dup", "role": "DEVELOPER"})),
            Some(&admin),
            Some(&unique("idem")),
        )
        .await;
    assert_eq!(taken.body["code"], "username_taken");
    let platform_role = env
        .call_from(env.ip, Method::POST, "/api/v1/organization/members",
            Some(json!({"username": unique("x"), "display_name": "x", "role": "PLATFORM_SUPER_ADMIN"})), Some(&admin), Some(&unique("idem")))
        .await;
    assert_eq!(platform_role.status, StatusCode::UNPROCESSABLE_ENTITY);
    let password_hash: Option<String> =
        sqlx::query_scalar("SELECT temp_password_hash FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert!(
        password_hash.unwrap().starts_with("$argon2id$"),
        "only the hash is stored"
    );

    // Reissue only before activation.
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/temporary-password"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let new_temporary = r.body["temporary_password"].as_str().unwrap().to_owned();
    assert_eq!(
        env.password_step(env.ip, &username, &temporary)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let enrolled = env.onboard(&username, &new_temporary).await;
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/temporary-password"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["code"], "member_not_eligible");

    // Suspension revokes sessions immediately; reinstatement restores access.
    let dev = env.login(&username, &enrolled.secret).await;
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/suspend"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["status"], "suspended");
    assert_eq!(
        env.call(Method::GET, "/api/v1/auth/session", None, Some(&dev))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        env.login_from(env.ip, &username, &enrolled.secret)
            .await
            .is_err()
    );
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/reinstate"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["status"], "active");
    let dev = env.login(&username, &enrolled.secret).await;

    // Administrator-assisted TOTP reset: sessions revoked, re-enrollment required.
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/totp-reset"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["mfa_enrolled"], false);
    assert_eq!(
        env.call(Method::GET, "/api/v1/auth/session", None, Some(&dev))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    env.advance(Duration::seconds(31));
    let r = env
        .password_step(env.ip, &username, PERMANENT_PASSWORD)
        .await;
    assert_eq!(r.body["next_step"], "totp_enrollment");
    let reenrolled = env.enroll(r.body["flow_token"].as_str().unwrap()).await;
    env.login(&username, &reenrolled.secret).await;

    // Revocation is terminal.
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/revoke"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["status"], "revoked");
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{id}/reinstate"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["code"], "member_not_eligible");

    let actions = env.audit_actions(org).await;
    for expected in [
        "user.created",
        "user.temporary_password_reissued",
        "user.activated",
        "user.suspended",
        "user.reinstated",
        "user.totp_reset",
        "user.revoked",
        "session.revoked",
    ] {
        assert!(actions.iter().any(|a| a == expected), "missing {expected}");
    }
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn promotion_and_last_active_admin_protection() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (_, admin, admin_id) = env.organization(&sa).await;
    let (dev_id, dev, dev_secret) = env.member(&admin, "DEVELOPER").await;

    // Sole active admin cannot suspend or revoke itself.
    for action in ["suspend", "revoke"] {
        let r = env
            .call(
                Method::POST,
                &format!("/api/v1/organization/members/{admin_id}/{action}"),
                None,
                Some(&admin),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.body["code"], "last_organization_admin");
    }
    // Developers cannot manage members.
    let dev_client = env.login(&dev, &dev_secret).await;
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{admin_id}/suspend"),
            None,
            Some(&dev_client),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{dev_id}/promote"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["role"], "ORGANIZATION_ADMIN");
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{dev_id}/promote"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.body["code"], "member_not_eligible");

    // With a second active admin, the first may be suspended; the remaining one is protected.
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{admin_id}/suspend"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let second = env.login(&dev, &dev_secret).await;
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{dev_id}/revoke"),
            None,
            Some(&second),
        )
        .await;
    assert_eq!(r.body["code"], "last_organization_admin");

    // Concurrent attempts cannot remove both admins.
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/organization/members/{admin_id}/reinstate"),
            None,
            Some(&second),
        )
        .await;
    assert_eq!(r.body["status"], "active");
    let suspend_first = format!("/api/v1/organization/members/{admin_id}/suspend");
    let suspend_second = format!("/api/v1/organization/members/{dev_id}/suspend");
    let (a, b) = tokio::join!(
        env.call(Method::POST, &suspend_first, None, Some(&second)),
        env.call(Method::POST, &suspend_second, None, Some(&second)),
    );
    let succeeded = [a.status, b.status]
        .iter()
        .filter(|s| **s == StatusCode::OK)
        .count();
    assert_eq!(
        succeeded, 1,
        "exactly one of two concurrent suspensions may succeed: {:?} {:?}",
        a.body, b.body
    );
}

// ------------------------------------------------------------------ permissions

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn permission_grants_and_production_write_controls() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    let (dev_id, dev, secret) = env.member(&admin, "DEVELOPER").await;
    let grants = format!("/api/v1/organization/members/{dev_id}/grants");

    let r = env
        .call_from(env.ip, Method::POST, &grants, Some(json!({"bundle": "DATABASE_READ", "scope": {"type": "project", "id": Uuid::now_v7()}})), Some(&admin), Some(&unique("idem")))
        .await;
    assert_eq!(r.body["code"], "scope_not_available");
    for bundle in ["DATABASE_READ", "DATABASE_WRITE"] {
        let r = env
            .call_from(
                env.ip,
                Method::POST,
                &grants,
                Some(json!({"bundle": bundle, "scope": {"type": "organization"}})),
                Some(&admin),
                Some(&unique("idem")),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }
    let dup = env
        .call_from(
            env.ip,
            Method::POST,
            &grants,
            Some(json!({"bundle": "DATABASE_READ", "scope": {"type": "organization"}})),
            Some(&admin),
            Some(&unique("idem")),
        )
        .await;
    assert_eq!(dup.body["code"], "grant_exists");

    let client = env.login(&dev, &secret).await;
    let me = env
        .call(Method::GET, "/api/v1/auth/session", None, Some(&client))
        .await;
    let perms: HashSet<&str> = me.body["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(
        perms.contains("schema.read")
            && perms.contains("query.execute.write")
            && !perms.contains("production.write")
    );
    assert!(!perms.contains("organization.users.manage"));

    // In-memory evaluation from the authenticated principal.
    let ctx = stacknerve::audit::RequestContext {
        source_ip: env.ip,
        request_id: Uuid::now_v7(),
    };
    let principal = session::authenticate(&env.state, &client.session, &ctx)
        .await
        .unwrap()
        .principal;
    let production = ResourcePath {
        production: true,
        ..ResourcePath::organization(org)
    };
    assert!(principal.allows(
        Permission::QueryExecuteWrite,
        &ResourcePath::organization(org)
    ));
    assert!(
        !principal.allows(Permission::QueryExecuteWrite, &production),
        "production writes need production.write"
    );
    assert!(principal.allows(Permission::QueryExecuteRead, &production));
    assert!(
        !principal.allows(
            Permission::SchemaRead,
            &ResourcePath::organization(Uuid::now_v7())
        ),
        "no access to other organizations"
    );

    let r = env
        .call_from(
            env.ip,
            Method::POST,
            &grants,
            Some(json!({"bundle": "PRODUCTION_WRITE", "scope": {"type": "organization"}})),
            Some(&admin),
            Some(&unique("idem")),
        )
        .await;
    let production_grant = r.body["id"].as_str().unwrap().to_owned();
    let principal = session::authenticate(&env.state, &client.session, &ctx)
        .await
        .unwrap()
        .principal;
    assert!(principal.allows(Permission::QueryExecuteWrite, &production));

    // Revocation takes effect on the next request (grants are loaded per request).
    let r = env
        .call(
            Method::DELETE,
            &format!("{grants}/{production_grant}"),
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let principal = session::authenticate(&env.state, &client.session, &ctx)
        .await
        .unwrap()
        .principal;
    assert!(!principal.allows(Permission::QueryExecuteWrite, &production));
    // Developers cannot grant themselves anything.
    let r = env
        .call_from(
            env.ip,
            Method::POST,
            &grants,
            Some(json!({"bundle": "PRODUCTION_WRITE", "scope": {"type": "organization"}})),
            Some(&client),
            Some(&unique("idem")),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let catalog = env
        .call(
            Method::GET,
            "/api/v1/authorization/catalog",
            None,
            Some(&client),
        )
        .await;
    assert_eq!(catalog.body["permissions"].as_array().unwrap().len(), 16);
    let actions = env.audit_actions(org).await;
    assert!(
        actions.iter().any(|a| a == "permission.granted")
            && actions.iter().any(|a| a == "permission.revoked")
    );
}

// ------------------------------------------------------------------ audit

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn audit_read_authorization_and_metadata_redaction() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org_a, admin_a, _) = env.organization(&sa).await;
    let (org_b, admin_b, _) = env.organization(&sa).await;
    let (_, dev, secret) = env.member(&admin_a, "DEVELOPER").await;
    let dev_client = env.login(&dev, &secret).await;

    // Developer: no audit visibility by default.
    assert_eq!(
        env.call(
            Method::GET,
            "/api/v1/organization/audit/security-events",
            None,
            Some(&dev_client)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(
            Method::GET,
            "/api/v1/platform/audit/security-events",
            None,
            Some(&dev_client)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    // Organization Admin: own organization only, no platform view.
    assert_eq!(
        env.call(
            Method::GET,
            "/api/v1/platform/audit/security-events",
            None,
            Some(&admin_b)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let own = env
        .call(
            Method::GET,
            "/api/v1/organization/audit/security-events?limit=100",
            None,
            Some(&admin_b),
        )
        .await;
    assert!(
        own.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| uuid(&e["organization_id"]) == org_b)
    );
    // Super Admin: every organization, filterable.
    for org in [org_a, org_b] {
        let r = env.call(Method::GET, &format!("/api/v1/platform/audit/security-events?organization_id={org}&action=user.created"), None, Some(&sa)).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(!r.body["items"].as_array().unwrap().is_empty());
    }
    let r = env
        .call(
            Method::GET,
            "/api/v1/platform/audit/database-activity",
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = env
        .call(
            Method::GET,
            "/api/v1/platform/audit/security-events?action=nope",
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // The runtime role cannot alter audit history.
    let mut tx = db::begin(&env.state.db, DbScope::tenant(Uuid::now_v7(), Some(org_a)))
        .await
        .unwrap();
    let update = sqlx::query(
        "UPDATE audit_security_events SET outcome = 'success' WHERE organization_id = $1",
    )
    .bind(org_a)
    .execute(&mut *tx)
    .await;
    assert_eq!(
        update
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("42501")
    );

    // Redaction: no secret material anywhere in audit storage.
    let all: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(e)::text FROM audit_security_events e WHERE organization_id = ANY($1)",
    )
    .bind(vec![org_a, org_b])
    .fetch_all(&env.owner)
    .await
    .unwrap();
    let joined = all.join("\n");
    for secret_value in [
        dev_client.session.as_str(),
        dev_client.csrf.as_str(),
        PERMANENT_PASSWORD,
        &BASE32_NOPAD.encode(&secret),
    ] {
        assert!(
            !joined.contains(secret_value),
            "audit storage contains secret material"
        );
    }
    assert!(!joined.contains("argon2"));
    let detail_keys: HashSet<String> = sqlx::query_scalar(
        "SELECT DISTINCT jsonb_object_keys(details) FROM audit_security_events WHERE organization_id = ANY($1)",
    )
    .bind(vec![org_a, org_b])
    .fetch_all(&env.owner)
    .await
    .unwrap()
    .into_iter()
    .collect();
    let allowed: HashSet<&str> = [
        "reason",
        "next_step",
        "stage",
        "role",
        "initial_access",
        "slug",
        "flow",
        "attempt",
        "remaining",
        "from_role",
        "to_role",
        "previous_status",
        "status",
        "bundle",
        "scope_type",
        "user_id",
        "entries",
        "previous_entries",
    ]
    .into();
    for key in &detail_keys {
        assert!(
            allowed.contains(key.as_str()),
            "unexpected audit detail key {key}"
        );
    }
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn audit_hash_chain_and_activity_checkpoints_detect_tampering() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    env.member(&admin, "DEVELOPER").await;
    let scope = PlatformAuditScope::local_operator();
    let report = chain::verify_stream(&env.state.db, PlatformAuditScope::local_operator(), org)
        .await
        .unwrap();
    assert!(report.is_intact(), "{report:?}");
    assert!(report.events_verified >= 5);

    // Tamper with one event as the owner (simulating a privileged database attacker who
    // bypasses the append-only trigger), verify, then restore the original value.
    let owner_edit = |outcome: &'static str| {
        let owner = env.owner.clone();
        async move {
            let mut tx = owner.begin().await.unwrap();
            sqlx::query("ALTER TABLE audit_security_events DISABLE TRIGGER audit_security_events_append_only").execute(&mut *tx).await.unwrap();
            sqlx::query(
                "UPDATE audit_security_events SET outcome = $2 WHERE stream_id = $1 AND seq = 2",
            )
            .bind(org)
            .bind(outcome)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query("ALTER TABLE audit_security_events ENABLE TRIGGER audit_security_events_append_only").execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
        }
    };
    let original: String = sqlx::query_scalar(
        "SELECT outcome FROM audit_security_events WHERE stream_id = $1 AND seq = 2",
    )
    .bind(org)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    owner_edit(if original == "failure" {
        "success"
    } else {
        "failure"
    })
    .await;
    let tampered = chain::verify_stream(&env.state.db, scope, org)
        .await
        .unwrap();
    owner_edit(if original == "failure" {
        "failure"
    } else {
        "success"
    })
    .await;
    assert!(!tampered.is_intact());
    println!("tamper detected: {:?}", tampered.failure);
    assert!(
        chain::verify_stream(&env.state.db, scope, org)
            .await
            .unwrap()
            .is_intact()
    );

    // Database activity: compact events, checkpointed and verified.
    let actor: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE organization_id = $1 LIMIT 1")
        .bind(org)
        .fetch_one(&env.owner)
        .await
        .unwrap();
    let mut tx = db::begin(&env.state.db, DbScope::organization_task(org))
        .await
        .unwrap();
    for (i, category) in [
        ActivityCategory::SchemaViewed,
        ActivityCategory::QueryReadExecuted,
        ActivityCategory::DataUpdated,
    ]
    .into_iter()
    .enumerate()
    {
        activity::record(
            &mut tx,
            &NewActivityEvent {
                organization_id: org,
                project_id: None,
                environment_id: None,
                connection_id: Some(Uuid::now_v7()),
                actor_user_id: actor,
                category,
                occurred_at: env.now(),
                source_ip: Some(env.ip),
                result: ActivityResult::Success,
                duration_ms: 12,
                affected_rows: Some(i as u64),
                request_id: Some(Uuid::now_v7()),
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let cp = activity::checkpoint(&env.state.db, org, StdDuration::ZERO, env.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cp.event_count, 3);
    assert!(
        activity::checkpoint(&env.state.db, org, StdDuration::ZERO, env.now())
            .await
            .unwrap()
            .is_none()
    );
    let report = activity::verify(&env.state.db, scope, org).await.unwrap();
    assert_eq!(
        (
            report.checkpoints_verified,
            report.events_verified,
            report.failure
        ),
        (1, 3, None)
    );
    let r = env
        .call(
            Method::GET,
            "/api/v1/organization/audit/database-activity?category=database.data.updated",
            None,
            Some(&admin),
        )
        .await;
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let keys: HashSet<&str> = items[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert!(!keys.iter().any(|k| k.contains("query")
        || k.contains("sql")
        || k.contains("param")
        || k.contains("result_set")));
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn audit_cursor_pagination_is_complete_and_stable() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (org, admin, _) = env.organization(&sa).await;
    for _ in 0..4 {
        env.member(&admin, "DEVELOPER").await;
    }
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_security_events WHERE organization_id = $1")
            .bind(org)
            .fetch_one(&env.owner)
            .await
            .unwrap();
    let mut seen: Vec<Uuid> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let path = match &cursor {
            Some(c) => format!("/api/v1/organization/audit/security-events?limit=7&cursor={c}"),
            None => "/api/v1/organization/audit/security-events?limit=7".to_owned(),
        };
        let r = env.call(Method::GET, &path, None, Some(&admin)).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let items = r.body["items"].as_array().unwrap();
        assert!(items.len() <= 7);
        seen.extend(items.iter().map(|e| uuid(&e["id"])));
        pages += 1;
        match r.body["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    // Events written by the reads themselves (none) and during pagination do not disturb it.
    let unique_ids: HashSet<Uuid> = seen.iter().copied().collect();
    assert_eq!(unique_ids.len(), seen.len(), "no duplicates across pages");
    assert!(
        i64::try_from(seen.len()).unwrap() >= total,
        "all events present"
    );
    assert!(pages >= 3);
    let r = env
        .call(
            Method::GET,
            "/api/v1/organization/audit/security-events?cursor=bm90LWEtY3Vyc29y",
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = env
        .call(
            Method::GET,
            "/api/v1/organization/audit/security-events?limit=1000",
            None,
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ------------------------------------------------------------------ approved additions (2026-12-20)

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn super_admin_reissues_only_a_never_activated_initial_admin_credential() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let admin = unique("adm");
    let r = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/platform/organizations",
            Some(json!({"slug": unique("org"), "name": "Reissue Org", "initial_admin": {"username": admin, "display_name": "Org Admin"}})),
            Some(&sa),
            Some(&unique("idem")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let org = uuid(&r.body["organization"]["id"]);
    let admin_id = uuid(&r.body["initial_admin"]["id"]);
    let first = r.body["credential"]["temporary_password"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/api/v1/platform/organizations/{org}/initial-admin/temporary-password");

    // CSRF is required like every other mutation.
    let mut no_csrf = sa.clone();
    no_csrf.csrf = "wrong".into();
    let r = env.call(Method::POST, &path, None, Some(&no_csrf)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Unknown organization -> 404.
    let r = env
        .call(
            Method::POST,
            &format!(
                "/api/v1/platform/organizations/{}/initial-admin/temporary-password",
                Uuid::now_v7()
            ),
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Reissue: returns the member and a new one-time credential; the first stops working.
    let r = env.call(Method::POST, &path, None, Some(&sa)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(uuid(&r.body["member"]["id"]), admin_id);
    assert_eq!(r.body["member"]["status"], "pending_activation");
    let second = r.body["credential"]["temporary_password"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(first, second);
    let r = env.password_step(env.ip, &admin, &first).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["code"], "invalid_credentials");

    // The reissued password activates the account normally.
    let enrolled = env.onboard(&admin, &second).await;
    let org_admin = env.login(&admin, &enrolled.secret).await;

    // Once the organization has an active admin, the Super Admin can no longer reissue.
    let r = env.call(Method::POST, &path, None, Some(&sa)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.body["code"], "organization_has_active_admin");

    // Organization Admins cannot call the platform endpoint.
    let r = env.call(Method::POST, &path, None, Some(&org_admin)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Audited in the organization's stream, without the credential.
    let (action, reason): (String, Option<String>) = sqlx::query_as(
        "SELECT action, details->>'reason' FROM audit_security_events \
         WHERE organization_id = $1 AND action = 'user.temporary_password_reissued'",
    )
    .bind(org)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert_eq!(action, "user.temporary_password_reissued");
    assert_eq!(reason.as_deref(), Some("initial_admin_not_activated"));
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn audit_events_carry_actor_username_and_organization_slug() {
    let env = Env::new().await;
    let (sa, sa_username) = env.super_admin().await;
    let slug = unique("org");
    let admin = unique("adm");
    let r = env
        .call_from(
            env.ip,
            Method::POST,
            "/api/v1/platform/organizations",
            Some(json!({"slug": slug, "name": "Label Org", "initial_admin": {"username": admin, "display_name": "Org Admin"}})),
            Some(&sa),
            Some(&unique("idem")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let org = uuid(&r.body["organization"]["id"]);
    let temporary = r.body["credential"]["temporary_password"]
        .as_str()
        .unwrap()
        .to_owned();
    let enrolled = env.onboard(&admin, &temporary).await;
    let org_admin = env.login(&admin, &enrolled.secret).await;
    let (other_org, _, _) = env.organization(&sa).await;

    // Platform audit: every event of this organization carries the slug; actors are named.
    let r = env
        .call(
            Method::GET,
            &format!("/api/v1/platform/audit/security-events?organization_id={org}&limit=100"),
            None,
            Some(&sa),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let items = r.body["items"].as_array().unwrap();
    assert!(!items.is_empty());
    for e in items {
        assert_eq!(e["organization_slug"], slug.as_str());
        if e["actor_user_id"].is_null() {
            assert!(e["actor_username"].is_null());
        } else {
            assert!(e["actor_username"].is_string(), "{e}");
        }
    }
    let created = items
        .iter()
        .find(|e| e["action"] == "organization.created")
        .unwrap();
    assert_eq!(created["actor_username"], sa_username.as_str());
    assert!(
        items
            .iter()
            .any(|e| e["action"] == "auth.login.succeeded" && e["actor_username"] == admin.as_str())
    );

    // Organization audit: own members and the platform admin who created it are named.
    let r = env
        .call(
            Method::GET,
            "/api/v1/organization/audit/security-events?limit=100",
            None,
            Some(&org_admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let items = r.body["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .all(|e| e["organization_slug"] == slug.as_str())
    );
    let created = items
        .iter()
        .find(|e| e["action"] == "organization.created")
        .unwrap();
    assert_eq!(created["actor_username"], sa_username.as_str());

    // The label function itself refuses to name another organization's users or slug
    // from an organization scope (defence in depth beneath the org-pinned query).
    let other_admin: Uuid = sqlx::query_scalar(
        "SELECT id FROM users WHERE organization_id = $1 AND role = 'ORGANIZATION_ADMIN' LIMIT 1",
    )
    .bind(other_org)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let actor: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(&admin)
        .fetch_one(&env.owner)
        .await
        .unwrap();
    let mut tx = stacknerve::db::begin(
        &env.state.db,
        stacknerve::db::DbScope::tenant_read_only(actor, org),
    )
    .await
    .unwrap();
    let rows: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, label FROM audit_labels($1, $2)")
        .bind(vec![other_admin, actor])
        .bind(vec![other_org, org])
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let ids: HashSet<Uuid> = rows.iter().map(|(id, _)| *id).collect();
    assert!(ids.contains(&actor) && ids.contains(&org));
    assert!(!ids.contains(&other_admin) && !ids.contains(&other_org));

    // Without an audit scope the function refuses entirely.
    let mut tx = stacknerve::db::begin(&env.state.db, stacknerve::db::DbScope::anonymous())
        .await
        .unwrap();
    let err = sqlx::query("SELECT * FROM audit_labels($1, $2)")
        .bind(vec![actor])
        .bind(Vec::<Uuid>::new())
        .fetch_all(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

// ------------------------------------------------------------------ query counts & benchmark

#[derive(Clone, Default)]
struct QueryCounter(Arc<AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for QueryCounter {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() == "sqlx::query" {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn count_queries<F, T>(future: F) -> (T, usize)
where
    F: std::future::Future<Output = T>,
{
    let counter = QueryCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    let guard = tracing::subscriber::set_default(subscriber);
    let out = future.await;
    drop(guard);
    let n = counter.0.load(Ordering::SeqCst);
    (out, n)
}

#[tokio::test]
#[ignore = "requires the local PostgreSQL test database (DATABASE_TEST_NAME in .env)"]
async fn query_counts_do_not_grow_with_data_size() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let (_, admin, _) = env.organization(&sa).await;
    let (dev_id, dev, secret) = env.member(&admin, "DEVELOPER").await;
    let client = env.login(&dev, &secret).await;
    let ctx = stacknerve::audit::RequestContext {
        source_ip: env.ip,
        request_id: Uuid::now_v7(),
    };

    let (_, auth_few) =
        count_queries(session::authenticate(&env.state, &client.session, &ctx)).await;
    assert!(auth_few > 0, "query counting must observe sqlx statements");
    // Add grants and allowlist entries: still the same number of statements per request.
    for bundle in [
        "DATABASE_READ",
        "DATABASE_WRITE",
        "BULK_UPDATE",
        "PRODUCTION_WRITE",
    ] {
        env.call_from(
            env.ip,
            Method::POST,
            &format!("/api/v1/organization/members/{dev_id}/grants"),
            Some(json!({"bundle": bundle, "scope": {"type": "organization"}})),
            Some(&admin),
            Some(&unique("idem")),
        )
        .await;
    }
    let entries: Vec<String> = (0..20)
        .map(|i| format!("127.{i}.0.0/16"))
        .chain([format!("{}", env.ip)])
        .collect();
    let r = env
        .call(
            Method::PUT,
            &format!("/api/v1/organization/members/{dev_id}/ip-allowlist"),
            Some(json!({"entries": entries})),
            Some(&admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let (_, auth_many) =
        count_queries(session::authenticate(&env.state, &client.session, &ctx)).await;
    assert_eq!(
        auth_few, auth_many,
        "session + grants + allowlist load must not be per-row"
    );

    let (_, list_small) = count_queries(env.call(
        Method::GET,
        "/api/v1/platform/organizations?limit=2",
        None,
        Some(&sa),
    ))
    .await;
    let (_, list_large) = count_queries(env.call(
        Method::GET,
        "/api/v1/platform/organizations?limit=100",
        None,
        Some(&sa),
    ))
    .await;
    assert_eq!(
        list_small, list_large,
        "organization list with counts must not be N+1"
    );
    let (_, members_small) = count_queries(env.call(
        Method::GET,
        "/api/v1/organization/members?limit=1",
        None,
        Some(&admin),
    ))
    .await;
    let (_, members_large) = count_queries(env.call(
        Method::GET,
        "/api/v1/organization/members?limit=100",
        None,
        Some(&admin),
    ))
    .await;
    assert_eq!(members_small, members_large);
    println!(
        "query counts: authenticate={auth_many} org_list={list_large} member_list={members_large}"
    );
}

#[tokio::test]
#[ignore = "benchmark: requires the local PostgreSQL test database; run with --nocapture"]
async fn audit_write_benchmark() {
    let env = Env::new().await;
    let (sa, _) = env.super_admin().await;
    let mut orgs = Vec::new();
    for _ in 0..4 {
        orgs.push(env.organization(&sa).await.0);
    }
    let actor: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE organization_id = $1 LIMIT 1")
        .bind(orgs[0])
        .fetch_one(&env.owner)
        .await
        .unwrap();
    let per_org = 250usize;

    // Security events: one stream lock per organization; streams append in parallel.
    let start = Instant::now();
    let tasks = orgs.iter().map(|&org| {
        let pool = env.state.db.clone();
        let now = env.now();
        tokio::spawn(async move {
            for _ in 0..per_org {
                let mut tx = db::begin(&pool, DbScope::organization_task(org))
                    .await
                    .unwrap();
                chain::append(
                    &mut tx,
                    now,
                    stacknerve::audit::NewSecurityEvent::new(
                        stacknerve::audit::SecurityAction::PermissionGranted,
                        stacknerve::audit::Outcome::Success,
                        Some(org),
                    )
                    .actor(actor),
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
        })
    });
    for task in tasks.collect::<Vec<_>>() {
        task.await.unwrap();
    }
    let security = start.elapsed();

    // Database activity: lock-free inserts, then one checkpoint per organization.
    let start = Instant::now();
    let tasks = orgs.iter().map(|&org| {
        let pool = env.state.db.clone();
        let now = env.now();
        tokio::spawn(async move {
            for _ in 0..per_org {
                let mut tx = db::begin(&pool, DbScope::organization_task(org))
                    .await
                    .unwrap();
                activity::record(
                    &mut tx,
                    &NewActivityEvent {
                        organization_id: org,
                        project_id: None,
                        environment_id: None,
                        connection_id: None,
                        actor_user_id: actor,
                        category: ActivityCategory::QueryReadExecuted,
                        occurred_at: now,
                        source_ip: None,
                        result: ActivityResult::Success,
                        duration_ms: 3,
                        affected_rows: Some(10),
                        request_id: None,
                    },
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
        })
    });
    for task in tasks.collect::<Vec<_>>() {
        task.await.unwrap();
    }
    let activity_insert = start.elapsed();
    let start = Instant::now();
    for &org in &orgs {
        activity::checkpoint(&env.state.db, org, StdDuration::ZERO, env.now())
            .await
            .unwrap();
    }
    let checkpoint = start.elapsed();
    let start = Instant::now();
    for &org in &orgs {
        assert!(
            chain::verify_stream(&env.state.db, PlatformAuditScope::local_operator(), org)
                .await
                .unwrap()
                .is_intact()
        );
    }
    let verify = start.elapsed();
    let n = (per_org * orgs.len()) as f64;
    println!(
        "audit benchmark ({} events per kind, 4 organizations, 4 concurrent writers)",
        n
    );
    println!(
        "  security events : {:>8.0} events/s ({:?})",
        n / security.as_secs_f64(),
        security
    );
    println!(
        "  activity events : {:>8.0} events/s ({:?})",
        n / activity_insert.as_secs_f64(),
        activity_insert
    );
    println!("  checkpoints     : {:?} for {} events", checkpoint, n);
    println!(
        "  chain verify    : {:>8.0} events/s ({:?})",
        n / verify.as_secs_f64(),
        verify
    );
}
