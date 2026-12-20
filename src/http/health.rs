//! Health endpoints.
//!
//! - `GET /health/live`: process is up and serving HTTP. Never touches the database.
//! - `GET /health/ready`: the platform database is reachable within a bounded time.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::db;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct LivenessResponse {
    pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ReadinessResponse {
    pub status: &'static str,
    pub checks: ReadinessChecks,
}

#[derive(Debug, Serialize)]
pub struct ReadinessChecks {
    pub database: &'static str,
}

pub async fn live() -> Response {
    no_store(StatusCode::OK, Json(LivenessResponse { status: "ok" }))
}

pub async fn ready(State(state): State<AppState>) -> Response {
    match db::check_connectivity(&state.db, state.readiness_timeout).await {
        Ok(()) => no_store(
            StatusCode::OK,
            Json(ReadinessResponse {
                status: "ready",
                checks: ReadinessChecks { database: "up" },
            }),
        ),
        Err(error) => {
            tracing::warn!(
                kind = error.kind(),
                error = %error,
                "readiness check failed: platform database unavailable"
            );
            no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ReadinessResponse {
                    status: "not_ready",
                    checks: ReadinessChecks { database: "down" },
                }),
            )
        }
    }
}

/// Health responses must never be cached by intermediaries.
fn no_store(status: StatusCode, body: impl IntoResponse) -> Response {
    let mut response: Response = (status, body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
