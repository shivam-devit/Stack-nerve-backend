//! HTTP server: routing, cross-cutting middleware and graceful serving.

mod admin;
mod auth;
mod connectors;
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

use self::connectors as cx;
use tokio::net::TcpListener;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::error::{ApiError, panic_response};
use crate::state::AppState;

/// Upper bound for any single request; also bounds graceful-shutdown drain time.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest accepted request body for ordinary API calls (small JSON documents).
pub const REQUEST_BODY_LIMIT_BYTES: usize = 64 * 1024;
/// Largest accepted body for data-operation previews (value lists, record values).
pub const DATA_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;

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
        .merge(phase3())
        .layer(RequestBodyLimitLayer::new(REQUEST_BODY_LIMIT_BYTES))
        .merge(data_operations().layer(RequestBodyLimitLayer::new(DATA_BODY_LIMIT_BYTES)))
        .layer(map_response(no_store))
}

/// Projects, environments, endpoints, credentials, connections and schema intelligence.
fn phase3() -> Router<AppState> {
    Router::new()
        .route("/projects", get(cx::list_projects).post(cx::create_project))
        .route(
            "/projects/{project_id}/environments",
            get(cx::list_environments).post(cx::create_environment),
        )
        .route(
            "/database-endpoints",
            get(cx::list_endpoints).post(cx::create_endpoint),
        )
        .route(
            "/database-endpoints/{endpoint_id}/credential-profiles",
            get(cx::list_credential_profiles).post(cx::create_credential_profile),
        )
        .route(
            "/database-endpoints/{endpoint_id}/credential-profiles/{profile_id}/rotate",
            post(cx::rotate_credential),
        )
        .route(
            "/database-endpoints/{endpoint_id}/databases",
            get(cx::list_logical_databases).post(cx::create_logical_database),
        )
        .route(
            "/database-endpoints/{endpoint_id}/discover-databases",
            post(cx::discover_databases),
        )
        .route("/connector-pools", get(cx::pool_stats))
        .route(
            "/connections",
            get(cx::list_connections).post(cx::create_connection),
        )
        .route(
            "/connections/{connection_id}",
            get(cx::get_connection).patch(cx::update_connection),
        )
        .route(
            "/connections/{connection_id}/test",
            post(cx::test_connection),
        )
        .route(
            "/connections/{connection_id}/snapshots",
            get(cx::list_snapshots).post(cx::refresh_snapshot),
        )
        .route(
            "/connections/{connection_id}/snapshots/compare",
            get(cx::compare_snapshots),
        )
        .route("/connections/{connection_id}/tables", get(cx::list_tables))
        .route(
            "/connections/{connection_id}/tables/{schema}/{table}",
            get(cx::get_table),
        )
        .route(
            "/connections/{connection_id}/tables/{schema}/{table}/records",
            get(cx::browse_records),
        )
        .route(
            "/connections/{connection_id}/tables/{schema}/{table}/records/lookup",
            post(cx::lookup_record),
        )
        .route("/connections/{connection_id}/graph", get(cx::graph))
        .route(
            "/connections/{connection_id}/relationships",
            get(cx::list_relationships).post(cx::configure_relationship),
        )
        .route("/schema/drift", post(cx::drift))
        .route("/schema/drift/acceptances", post(cx::accept_drift))
        .route("/data-operations", get(cx::list_operations))
        .route("/data-operations/{operation_id}", get(cx::get_operation))
        .route(
            "/data-operations/{operation_id}/approve",
            post(cx::approve_operation),
        )
        .route(
            "/data-operations/{operation_id}/execute",
            post(cx::execute_operation),
        )
        .route(
            "/data-operations/{operation_id}/reconcile",
            post(cx::reconcile_operation),
        )
}

/// Previews that may carry larger value lists get their own body limit.
fn data_operations() -> Router<AppState> {
    Router::new()
        .route(
            "/connections/{connection_id}/tables/{schema}/{table}/record-updates",
            post(cx::preview_record_update),
        )
        .route(
            "/data-operations/bulk-updates",
            post(cx::preview_bulk_update),
        )
}

/// Build the application router with all middleware applied.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .nest("/api/v1", api_v1())
        .fallback(not_found)
        .with_state(state)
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
