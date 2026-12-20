//! HTTP server: routing, cross-cutting middleware and graceful serving.

mod admin;
mod auth;
pub mod extract;
mod health;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::map_response;
use axum::response::Response;
use axum::routing::{delete, get, post};
use tokio::net::TcpListener;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::error::{ApiError, panic_response};
use crate::state::AppState;

/// Upper bound for any single request; also bounds graceful-shutdown drain time.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest accepted request body (all Phase 2 payloads are small JSON documents).
pub const REQUEST_BODY_LIMIT_BYTES: usize = 64 * 1024;

/// API responses may contain one-time secrets or personal data: never cache them.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn api_v1() -> Router<AppState> {
    Router::new()
        // Authentication and sessions.
        .route("/auth/login", post(auth::login))
        .route("/auth/login/totp", post(auth::login_totp))
        .route("/auth/enrollment/totp", post(auth::enrollment_start))
        .route(
            "/auth/enrollment/totp/verify",
            post(auth::enrollment_verify),
        )
        .route("/auth/enrollment/password", post(auth::enrollment_password))
        .route("/auth/session", get(auth::current_session))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/sessions", get(auth::list_sessions))
        .route("/auth/sessions/{session_id}", delete(auth::revoke_session))
        .route("/authorization/catalog", get(auth::catalog))
        // Platform (PLATFORM_SUPER_ADMIN).
        .route(
            "/platform/organizations",
            post(admin::create_organization).get(admin::list_organizations),
        )
        .route(
            "/platform/organizations/{organization_id}",
            get(admin::get_organization),
        )
        .route(
            "/platform/organizations/{organization_id}/users",
            get(admin::list_organization_users),
        )
        .route(
            "/platform/organizations/{organization_id}/initial-admin/temporary-password",
            post(admin::reissue_initial_admin_credential),
        )
        .route(
            "/platform/audit/security-events",
            get(admin::platform_security_events),
        )
        .route(
            "/platform/audit/database-activity",
            get(admin::platform_activity),
        )
        // Own organization (ORGANIZATION_ADMIN and members).
        .route("/organization", get(admin::own_organization))
        .route(
            "/organization/members",
            get(admin::list_members).post(admin::create_member),
        )
        .route("/organization/members/{user_id}", get(admin::get_member))
        .route(
            "/organization/members/{user_id}/promote",
            post(admin::promote),
        )
        .route(
            "/organization/members/{user_id}/suspend",
            post(admin::suspend),
        )
        .route(
            "/organization/members/{user_id}/reinstate",
            post(admin::reinstate),
        )
        .route(
            "/organization/members/{user_id}/revoke",
            post(admin::revoke),
        )
        .route(
            "/organization/members/{user_id}/temporary-password",
            post(admin::reissue_temporary_password),
        )
        .route(
            "/organization/members/{user_id}/totp-reset",
            post(admin::reset_totp),
        )
        .route(
            "/organization/members/{user_id}/ip-allowlist",
            get(admin::get_allowlist).put(admin::replace_allowlist),
        )
        .route(
            "/organization/members/{user_id}/grants",
            get(admin::list_grants).post(admin::create_grant),
        )
        .route(
            "/organization/members/{user_id}/grants/{grant_id}",
            delete(admin::revoke_grant),
        )
        .route(
            "/organization/audit/security-events",
            get(admin::organization_security_events),
        )
        .route(
            "/organization/audit/database-activity",
            get(admin::organization_activity),
        )
        .layer(map_response(no_store))
}

/// Build the application router with all middleware applied.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .nest("/api/v1", api_v1())
        .fallback(not_found)
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(REQUEST_BODY_LIMIT_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
        .layer(CatchPanicLayer::custom(panic_response))
}

async fn not_found() -> ApiError {
    ApiError::NotFound
}

/// Serve `router` on `listener` until `shutdown` completes, then drain in-flight requests.
/// The TCP peer address is made available to handlers (client IP resolution).
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
