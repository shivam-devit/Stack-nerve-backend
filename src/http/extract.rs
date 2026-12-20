//! Request extractors: client context, authenticated session (+ CSRF), JSON bodies, query
//! strings and path parameters with RFC 9457 error mapping, and session cookies.

use std::net::SocketAddr;

use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::audit::RequestContext;
use crate::error::{ApiError, FieldError};
use crate::identity::session::{self, AuthenticatedSession};
use crate::net::resolve_client_ip;
use crate::security::token::hash_token;
use crate::state::AppState;

pub const CSRF_HEADER: &str = "x-csrf-token";
pub const IDEMPOTENCY_HEADER: &str = "idempotency-key";

#[derive(Debug, Clone, Copy)]
pub struct CookieNames {
    pub session: &'static str,
    pub csrf: &'static str,
}

pub fn cookie_names(secure: bool) -> CookieNames {
    if secure {
        CookieNames {
            session: "__Host-sn_session",
            csrf: "__Host-sn_csrf",
        }
    } else {
        CookieNames {
            session: "sn_session",
            csrf: "sn_csrf",
        }
    }
}

/// `Set-Cookie` value. The session cookie is HttpOnly; the CSRF cookie is readable by the page
/// (double-submit) but the server compares the header with the hash stored on the session.
pub fn set_cookie(
    name: &str,
    value: &str,
    max_age_secs: i64,
    http_only: bool,
    secure: bool,
) -> Option<HeaderValue> {
    let mut cookie: String =
        format!("{name}={value}; Path=/; SameSite=Strict; Max-Age={max_age_secs}");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).ok()
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

/// Source address (trusted-proxy aware) and a fresh request id.
#[derive(Debug, Clone, Copy)]
pub struct Ctx(pub RequestContext);

impl FromRequestParts<AppState> for Ctx {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let ConnectInfo(peer) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::Internal("peer address unavailable".into()))?;
        Ok(Self(RequestContext {
            source_ip: resolve_client_ip(peer.ip(), &parts.headers, &state.trusted_proxies),
            request_id: Uuid::now_v7(),
        }))
    }
}

/// An authenticated request. Unsafe methods additionally require a valid `X-CSRF-Token`.
#[derive(Debug, Clone)]
pub struct Auth {
    pub session: AuthenticatedSession,
    pub ctx: RequestContext,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Ctx(ctx) = Ctx::from_request_parts(parts, state).await?;
        let names: CookieNames = cookie_names(state.cookie_secure);
        let token: &str = cookie(&parts.headers, names.session).ok_or(ApiError::Unauthenticated)?;
        let session: AuthenticatedSession = session::authenticate(state, token, &ctx).await?;
        let unsafe_method: bool =
            !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        if unsafe_method {
            let presented: &str = parts
                .headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .ok_or(ApiError::CsrfFailed)?;
            if presented.len() > 128
                || !constant_time_eq(&hash_token(presented), &session.csrf_hash)
            {
                return Err(ApiError::CsrfFailed);
            }
        }
        Ok(Self { session, ctx })
    }
}

/// Raw `Idempotency-Key` header (validated by the use case).
#[derive(Debug, Clone)]
pub struct IdempotencyHeader(pub Option<String>);

impl FromRequestParts<AppState> for IdempotencyHeader {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &AppState) -> Result<Self, ApiError> {
        Ok(Self(
            parts
                .headers
                .get(IDEMPOTENCY_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        ))
    }
}

/// JSON body; malformed input becomes `422 validation_failed` (problem details).
#[derive(Debug)]
pub struct Body<T>(pub T);

impl<T: DeserializeOwned> FromRequest<AppState> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, ApiError> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection(&rejection)),
        }
    }
}

fn json_rejection(rejection: &JsonRejection) -> ApiError {
    let message: &str = match rejection {
        JsonRejection::MissingJsonContentType(_) => "Content-Type must be application/json",
        JsonRejection::JsonSyntaxError(_) => "malformed JSON",
        JsonRejection::JsonDataError(_) => "invalid or unknown fields",
        _ => "invalid request body",
    };
    ApiError::Validation(vec![FieldError::new("body", message)])
}

/// Query string; invalid parameters become `422`.
#[derive(Debug)]
pub struct Q<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequestParts<AppState> for Q<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|_: QueryRejection| ApiError::validation("query", "invalid query parameters"))
    }
}

/// Path parameters; unparsable ids are reported as `404` (nothing can exist there).
#[derive(Debug)]
pub struct P<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequestParts<AppState> for P<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| Self(value))
            .map_err(|_: PathRejection| ApiError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing_finds_exact_name() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; sn_session=abc; sn_sessionx=zzz"),
        );
        assert_eq!(cookie(&headers, "sn_session"), Some("abc"));
        assert_eq!(cookie(&headers, "missing"), None);
    }

    #[test]
    fn set_cookie_attributes() {
        let local = set_cookie("sn_session", "t", 7200, true, false).unwrap();
        let local = local.to_str().unwrap();
        assert!(
            local.contains("HttpOnly")
                && local.contains("SameSite=Strict")
                && !local.contains("Secure")
        );
        let secure = set_cookie("__Host-sn_session", "t", 7200, true, true).unwrap();
        assert!(secure.to_str().unwrap().contains("; Secure"));
    }

    #[test]
    fn constant_time_comparison() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
