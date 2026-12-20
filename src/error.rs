//! HTTP-facing error type.
//!
//! Handlers return `Result<_, ApiError>`. Responses use RFC 9457 `application/problem+json`
//! and never expose internal error details; the detail is logged server-side instead.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

const PROBLEM_JSON: &str = "application/problem+json";

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("resource not found")]
    NotFound,
    #[error("service unavailable")]
    ServiceUnavailable,
    /// Unexpected failure. The inner message is logged, never returned to the client.
    #[error("internal error: {0}")]
    Internal(String),
}

/// RFC 9457 problem details body.
#[derive(Debug, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: &'static str,
    pub status: u16,
    pub code: &'static str,
}

impl ApiError {
    fn status(&self) -> StatusCode {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::ServiceUnavailable => "service_unavailable",
            Self::Internal(_) => "internal_error",
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NotFound => "Resource not found",
            Self::ServiceUnavailable => "Service unavailable",
            Self::Internal(_) => "Internal server error",
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(detail) = &self {
            tracing::error!(error = %detail, "unexpected application error");
        }
        let status: StatusCode = self.status();
        let body = Problem {
            kind: "about:blank",
            title: self.title(),
            status: status.as_u16(),
            code: self.code(),
        };
        problem_response(status, &body)
    }
}

/// Serialize a problem body with the correct content type.
pub fn problem_response(status: StatusCode, body: &Problem) -> Response {
    let mut response: Response = (status, axum::Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
    response
}

/// Response for a request handler that panicked. The panic payload is logged, not returned.
pub fn panic_response(payload: Box<dyn std::any::Any + Send + 'static>) -> Response {
    let message: &str = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("non-string panic payload");
    tracing::error!(panic = %message, "request handler panicked");
    let status: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
    problem_response(
        status,
        &Problem {
            kind: "about:blank",
            title: "Internal server error",
            status: status.as_u16(),
            code: "internal_error",
        },
    )
}
