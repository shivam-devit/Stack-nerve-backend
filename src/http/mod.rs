//! HTTP server: routing, cross-cutting middleware and graceful serving.

mod health;

use std::future::Future;
use std::io;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use tokio::net::TcpListener;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::error::{ApiError, panic_response};
use crate::state::AppState;

/// Upper bound for any single request; also bounds graceful-shutdown drain time.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Phase 1 exposes no endpoints that accept bodies; keep the limit small.
pub const REQUEST_BODY_LIMIT_BYTES: usize = 64 * 1024;

/// Build the application router with all middleware applied.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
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
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
}
