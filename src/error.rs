//! Application error type and its HTTP mapping.
//!
//! Use cases return `Result<_, ApiError>`. Responses use RFC 9457 `application/problem+json`
//! with a stable `code` and never expose internal details; those are logged server-side.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use uuid::Uuid;

use crate::audit::AuditForbidden;
use crate::connectors::ConnectorError;

const PROBLEM_JSON: &str = "application/problem+json";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

impl FieldError {
    pub fn new(field: &str, message: &str) -> Self {
        Self {
            field: field.to_owned(),
            message: message.to_owned(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("forbidden")]
    Forbidden,
    #[error("CSRF validation failed")]
    CsrfFailed,
    #[error("source IP not allowed")]
    IpNotAllowed,
    #[error("resource not found")]
    NotFound,
    #[error("conflict: {code}")]
    Conflict {
        code: &'static str,
        title: &'static str,
    },
    #[error("idempotent request already processed")]
    IdempotentReplay { resource_id: Uuid },
    #[error("idempotency key reused with a different request")]
    IdempotencyKeyReused,
    #[error("Idempotency-Key header required")]
    IdempotencyKeyRequired,
    #[error("validation failed")]
    Validation(Vec<FieldError>),
    #[error("too many attempts")]
    TooManyAttempts { retry_after_secs: u64 },
    #[error("service unavailable")]
    ServiceUnavailable,
    /// A customer database (connector) failure: classified, never the server's message.
    #[error("connector: {0}")]
    Connector(ConnectorError),
    /// Unexpected failure. The inner message is logged, never returned to the client.
    #[error("internal error: {0}")]
    Internal(String),
}

impl ApiError {
    pub fn validation(field: &str, message: &str) -> Self {
        Self::Validation(vec![FieldError::new(field, message)])
    }

    pub fn conflict(code: &'static str, title: &'static str) -> Self {
        Self::Conflict { code, title }
    }

    fn parts(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::InvalidCredentials => (
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "Invalid credentials",
            ),
            Self::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Authentication required",
            ),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden", "Forbidden"),
            Self::CsrfFailed => (
                StatusCode::FORBIDDEN,
                "csrf_failed",
                "CSRF validation failed",
            ),
            Self::IpNotAllowed => (
                StatusCode::FORBIDDEN,
                "ip_not_allowed",
                "Source address not allowed",
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found", "Resource not found"),
            Self::Conflict { code, title } => (StatusCode::CONFLICT, code, title),
            Self::IdempotentReplay { .. } => (
                StatusCode::CONFLICT,
                "idempotent_request_already_processed",
                "Request with this Idempotency-Key was already processed",
            ),
            Self::IdempotencyKeyReused => (
                StatusCode::CONFLICT,
                "idempotency_key_reused",
                "Idempotency-Key was used for a different request",
            ),
            Self::IdempotencyKeyRequired => (
                StatusCode::PRECONDITION_REQUIRED,
                "idempotency_key_required",
                "Idempotency-Key header required",
            ),
            Self::Validation(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "Validation failed",
            ),
            Self::TooManyAttempts { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_attempts",
                "Too many attempts",
            ),
            Self::ServiceUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "Service unavailable",
            ),
            Self::Connector(e) => match e {
                ConnectorError::CapacityExhausted => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    e.code(),
                    "Customer database connection capacity exhausted; retry shortly",
                ),
                ConnectorError::InvalidValue => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    e.code(),
                    "The database rejected a value",
                ),
                ConnectorError::ConstraintViolation => (
                    StatusCode::CONFLICT,
                    e.code(),
                    "The database rejected the change (constraint violation)",
                ),
                ConnectorError::Internal(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.code(),
                    "Connector error",
                ),
                _ => (
                    StatusCode::BAD_GATEWAY,
                    e.code(),
                    "Customer database request failed",
                ),
            },
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal server error",
            ),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        let kind: &str = crate::db::DatabaseError::classify(&error);
        match kind {
            "pool_timeout" | "unreachable" | "pool_closed" => Self::ServiceUnavailable,
            _ => Self::Internal(format!(
                "database error ({kind}): {}",
                crate::db::DatabaseError::describe(&error)
            )),
        }
    }
}

impl From<ConnectorError> for ApiError {
    fn from(error: ConnectorError) -> Self {
        Self::Connector(error)
    }
}

impl From<AuditForbidden> for ApiError {
    fn from(_: AuditForbidden) -> Self {
        Self::Forbidden
    }
}

/// RFC 9457 problem details body.
#[derive(Debug, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: &'static str,
    pub status: u16,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<FieldError>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<Uuid>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match &self {
            Self::Internal(detail) => {
                tracing::error!(error = %detail, "unexpected application error")
            }
            Self::ServiceUnavailable => {
                tracing::warn!("request failed: platform database unavailable")
            }
            Self::Connector(e) => {
                tracing::warn!(code = e.code(), error = %e, "customer database request failed")
            }
            _ => {}
        }
        let (status, code, title) = self.parts();
        let resource_id: Option<Uuid> = match &self {
            Self::IdempotentReplay { resource_id } => Some(*resource_id),
            _ => None,
        };
        let retry_after: Option<u64> = match &self {
            Self::TooManyAttempts { retry_after_secs } => Some(*retry_after_secs),
            _ => None,
        };
        let body = Problem {
            kind: "about:blank",
            title,
            status: status.as_u16(),
            code,
            errors: match self {
                Self::Validation(errors) => Some(errors),
                _ => None,
            },
            resource_id,
        };
        let mut response: Response = problem_response(status, &body);
        if let Some(seconds) = retry_after
            && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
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
            errors: None,
            resource_id: None,
        },
    )
}
