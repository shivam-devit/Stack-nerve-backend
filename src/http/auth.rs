//! `/api/v1/auth/*` and `/api/v1/authorization/catalog` handlers (translation only).

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::extract::{Auth, Body, Ctx, P, cookie_names, set_cookie};
use crate::authorization::{Bundle, Permission, Role};
use crate::error::ApiError;
use crate::identity::SESSION_ABSOLUTE_TTL;
use crate::identity::enrollment::{self, NextStep, TotpEnrollment};
use crate::identity::login::{self, FlowStep, SecondFactor};
use crate::identity::session::{self, CurrentSessionView, SessionSummary};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    username: String,
    password: SecretString,
}

pub async fn login(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Body(req): Body<LoginRequest>,
) -> Result<Json<FlowStep>, ApiError> {
    login::login(&state, &ctx, &req.username, &req.password)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginTotpRequest {
    flow_token: String,
    code: Option<String>,
    recovery_code: Option<SecretString>,
}

#[derive(Debug, Serialize)]
pub struct LoginResult {
    csrf_token: String,
    session: CurrentSessionView,
}

pub async fn login_totp(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Body(req): Body<LoginTotpRequest>,
) -> Result<Response, ApiError> {
    let factor: SecondFactor = match (req.code, req.recovery_code) {
        (Some(code), None) => {
            if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ApiError::validation("code", "must be 6 digits"));
            }
            SecondFactor::Totp(code)
        }
        (None, Some(recovery)) => SecondFactor::RecoveryCode(recovery),
        _ => {
            return Err(ApiError::validation(
                "code",
                "provide exactly one of code or recovery_code",
            ));
        }
    };
    let (issued, current) = login::login_totp(&state, &ctx, &req.flow_token, &factor).await?;
    let names = cookie_names(state.cookie_secure);
    let max_age: i64 = SESSION_ABSOLUTE_TTL.whole_seconds();
    let mut headers: HeaderMap = HeaderMap::new();
    for value in [
        set_cookie(
            names.session,
            &issued.token.value,
            max_age,
            true,
            state.cookie_secure,
        ),
        set_cookie(
            names.csrf,
            &issued.csrf_token.value,
            max_age,
            false,
            state.cookie_secure,
        ),
    ]
    .into_iter()
    .flatten()
    {
        headers.append(header::SET_COOKIE, value);
    }
    let body = LoginResult {
        csrf_token: issued.csrf_token.value,
        session: current.view(),
    };
    Ok((StatusCode::OK, headers, Json(body)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowTokenRequest {
    flow_token: String,
}

pub async fn enrollment_start(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Body(req): Body<FlowTokenRequest>,
) -> Result<Json<TotpEnrollment>, ApiError> {
    enrollment::start(&state, &ctx, &req.flow_token)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyTotpRequest {
    flow_token: String,
    code: String,
}

pub async fn enrollment_verify(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Body(req): Body<VerifyTotpRequest>,
) -> Result<Json<NextStep>, ApiError> {
    enrollment::verify(&state, &ctx, &req.flow_token, &req.code)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetPasswordRequest {
    flow_token: String,
    new_password: SecretString,
    confirm_password: SecretString,
}

pub async fn enrollment_password(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Body(req): Body<SetPasswordRequest>,
) -> Result<Json<NextStep>, ApiError> {
    enrollment::set_password(
        &state,
        &ctx,
        &req.flow_token,
        &req.new_password,
        &req.confirm_password,
    )
    .await
    .map(Json)
}

pub async fn current_session(auth: Auth) -> Json<CurrentSessionView> {
    Json(auth.session.view())
}

pub async fn logout(State(state): State<AppState>, auth: Auth) -> Result<Response, ApiError> {
    let principal = &auth.session.principal;
    session::revoke_own(&state, principal, &auth.ctx, principal.session_id).await?;
    let names = cookie_names(state.cookie_secure);
    let mut headers: HeaderMap = HeaderMap::new();
    for value in [
        set_cookie(names.session, "", 0, true, state.cookie_secure),
        set_cookie(names.csrf, "", 0, false, state.cookie_secure),
    ]
    .into_iter()
    .flatten()
    {
        headers.append(header::SET_COOKIE, value);
    }
    Ok((StatusCode::NO_CONTENT, headers).into_response())
}

#[derive(Debug, Serialize)]
pub struct Items<T> {
    pub items: Vec<T>,
}

pub async fn list_sessions(
    State(state): State<AppState>,
    auth: Auth,
) -> Result<Json<Items<SessionSummary>>, ApiError> {
    let items = session::list_own(&state, &auth.session.principal).await?;
    Ok(Json(Items { items }))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<StatusCode, ApiError> {
    session::revoke_own(&state, &auth.session.principal, &auth.ctx, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
pub struct RoleEntry {
    role: Role,
    permissions: Vec<Permission>,
}

#[derive(Debug, Serialize)]
pub struct BundleEntry {
    bundle: Bundle,
    permissions: Vec<Permission>,
}

#[derive(Debug, Serialize)]
pub struct Catalog {
    permissions: &'static [Permission],
    roles: Vec<RoleEntry>,
    bundles: Vec<BundleEntry>,
}

pub async fn catalog(_auth: Auth) -> Json<Catalog> {
    Json(Catalog {
        permissions: Permission::ALL,
        roles: Role::ALL
            .iter()
            .map(|&role| RoleEntry {
                role,
                permissions: role.permissions().iter().collect(),
            })
            .collect(),
        bundles: Bundle::ALL
            .iter()
            .map(|&bundle| BundleEntry {
                bundle,
                permissions: bundle.permissions().iter().collect(),
            })
            .collect(),
    })
}
