//! Tests against a real PostgreSQL instance configured in the repository `.env`.
//!
//! Ignored by default because they need the local database from
//! `db/bootstrap/local-bootstrap.sql`. Run with:
//!
//!     cargo test --test database -- --ignored --test-threads=1

use std::time::Duration;

use stacknerve::config::{Config, ConfigProfile};
use stacknerve::db::{self, PoolPurpose};

fn load(profile: ConfigProfile) -> Config {
    if let Err(error) = dotenvy::dotenv() {
        assert!(error.not_found(), "failed to read .env: {error}");
    }
    Config::from_env(profile).expect("valid .env configuration required for database tests")
}

#[tokio::test]
#[ignore = "requires local PostgreSQL configured in .env"]
async fn runtime_role_connects_and_pool_is_bounded() {
    let config = load(ConfigProfile::Api);
    let pool = db::create_lazy_pool(&config.database, PoolPurpose::Api);
    db::check_connectivity(&pool, Duration::from_secs(5))
        .await
        .unwrap();

    assert_eq!(
        pool.options().get_max_connections(),
        config.database.pool_max_connections
    );
    let (user, app_name, statement_timeout): (String, String, String) = sqlx::query_as(
        "SELECT current_user::text, current_setting('application_name'), current_setting('statement_timeout')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(user, config.database.username);
    assert_eq!(app_name, "stacknerve-api");
    assert_ne!(statement_timeout, "0");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires local PostgreSQL configured in .env"]
async fn migrations_apply_and_are_idempotent() {
    let config = load(ConfigProfile::Migrator);
    let pool = db::create_lazy_pool(&config.database, PoolPurpose::Migrations);
    db::run_migrations(&pool).await.unwrap();
    let second = db::run_migrations(&pool).await.unwrap();
    assert!(
        second.applied.is_empty(),
        "second run applied {:?}",
        second.applied
    );
    assert_eq!(second.known, db::MIGRATOR.iter().count());
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires local PostgreSQL configured in .env"]
async fn runtime_role_cannot_change_schema() {
    let config = load(ConfigProfile::Api);
    let pool = db::create_lazy_pool(&config.database, PoolPurpose::Api);
    let error = sqlx::query("CREATE TABLE stacknerve.should_not_exist (id int)")
        .execute(&pool)
        .await
        .unwrap_err();
    let code = error
        .as_database_error()
        .and_then(|e| e.code().map(|c| c.into_owned()));
    assert_eq!(
        code.as_deref(),
        Some("42501"),
        "expected insufficient_privilege"
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires local PostgreSQL configured in .env"]
async fn readiness_is_ok_with_database_available() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let config = load(ConfigProfile::Api);
    let pool = db::create_lazy_pool(&config.database, PoolPurpose::Api);
    let state = stacknerve::state::AppState::new(
        pool.clone(),
        Duration::from_secs(5),
        config.security.as_ref().unwrap(),
        std::sync::Arc::new(stacknerve::clock::SystemClock),
    )
    .unwrap();
    let response = stacknerve::http::router(state)
        .oneshot(Request::get("/health/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires local PostgreSQL configured in .env"]
async fn wrong_password_is_classified_as_authentication_failure() {
    let mut config = load(ConfigProfile::Api);
    config.database.password = secrecy::SecretString::from("definitely-wrong-password");
    let pool = db::create_lazy_pool(&config.database, PoolPurpose::Api);
    let error = db::check_connectivity(&pool, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), "authentication");
    pool.close().await;
}
