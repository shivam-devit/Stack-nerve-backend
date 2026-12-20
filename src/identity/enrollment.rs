//! TOTP enrollment (onboarding and re-enrollment after an administrator TOTP reset) and the
//! permanent password that activates an onboarding account.

use secrecy::{ExposeSecret, SecretSlice, SecretString};
use serde::Serialize;
use time::OffsetDateTime;

use super::{
    AuthUser, Flow, FlowPurpose, FlowRef, RECOVERY_CODE_COUNT, UserStatus, consume_flow,
    load_auth_user, lock_flow, lookup_flow, record_flow_failure, recovery_hash,
    replace_recovery_codes, totp_aad, user_event,
};
use crate::audit::{Details, Outcome, RequestContext, SecurityAction, chain};
use crate::db::{self, DbScope};
use crate::error::{ApiError, FieldError};
use crate::security::password::validate_new_password;
use crate::security::secret_box::{KEY_VERSION, Sealed};
use crate::security::{token, totp};
use crate::state::AppState;

const ENROLLMENT: &[FlowPurpose] = &[FlowPurpose::Onboarding, FlowPurpose::MfaEnrollment];

/// Enrollment material. Shown once; never stored in clear and never returned again.
#[derive(Serialize)]
pub struct TotpEnrollment {
    pub otpauth_uri: String,
    pub secret: String,
    pub qr_svg: String,
    pub recovery_codes: Vec<String>,
}

impl std::fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpEnrollment([REDACTED])")
    }
}

#[derive(Debug, Serialize)]
pub struct NextStep {
    pub next_step: &'static str,
}

/// The user state a flow purpose requires.
fn eligible(user: &AuthUser, purpose: FlowPurpose) -> bool {
    match purpose {
        FlowPurpose::Onboarding => user.status == UserStatus::PendingActivation,
        FlowPurpose::MfaEnrollment => {
            user.status == UserStatus::Active && user.totp_enrolled_at.is_none()
        }
        FlowPurpose::LoginMfa => false,
    }
}

async fn open(
    state: &AppState,
    ctx: &RequestContext,
    flow_ref: &FlowRef,
    accepted: &[FlowPurpose],
    now: OffsetDateTime,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, Flow, AuthUser), ApiError> {
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(flow_ref.user_id, flow_ref.organization_id),
    )
    .await?;
    let flow: Flow = lock_flow(&mut tx, flow_ref, accepted, now).await?;
    let user: AuthUser = load_auth_user(&mut tx, flow_ref.user_id, true)
        .await?
        .ok_or(ApiError::InvalidCredentials)?;
    if !eligible(&user, flow.purpose) {
        consume_flow(&mut tx, flow.id, now).await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    }
    if !user.ip_allowed(ctx.source_ip) {
        chain::append(
            &mut tx,
            now,
            user_event(&user, SecurityAction::IpDenied, Outcome::Denied, ctx)
                .details(Details::new().text("stage", "enrollment")),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    }
    Ok((tx, flow, user))
}

/// Generate a new TOTP secret and recovery codes for the flow (replacing earlier ones).
pub async fn start(
    state: &AppState,
    ctx: &RequestContext,
    flow_token: &str,
) -> Result<TotpEnrollment, ApiError> {
    let flow_ref: FlowRef = lookup_flow(&state.db, flow_token).await?;
    let now: OffsetDateTime = state.clock.now();
    let (mut tx, flow, user) = open(state, ctx, &flow_ref, ENROLLMENT, now).await?;

    let secret: [u8; totp::SECRET_BYTES] =
        totp::generate_secret().map_err(|e| ApiError::Internal(e.to_string()))?;
    let sealed: Sealed = state
        .secrets
        .seal(&secret, &totp_aad(user.id))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut codes: Vec<String> = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes: Vec<Vec<u8>> = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let code: String = token::recovery_code().map_err(|e| ApiError::Internal(e.to_string()))?;
        hashes.push(recovery_hash(user.id, &code).to_vec());
        codes.push(code);
    }
    sqlx::query(
        "UPDATE auth_flows SET pending_totp_ciphertext = $2, pending_totp_nonce = $3, \
           pending_recovery_hashes = $4, totp_verified_step = NULL WHERE id = $1",
    )
    .bind(flow.id)
    .bind(&sealed.ciphertext)
    .bind(sealed.nonce.as_slice())
    .bind(&hashes)
    .execute(&mut *tx)
    .await?;
    chain::append(
        &mut tx,
        now,
        user_event(
            &user,
            SecurityAction::TotpEnrollmentStarted,
            Outcome::Success,
            ctx,
        )
        .details(Details::new().text("flow", flow.purpose.as_str())),
    )
    .await?;
    tx.commit().await?;

    let uri: String = totp::otpauth_uri(&user.username, &secret);
    let qr_svg: String = totp::qr_svg(&uri).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(TotpEnrollment {
        secret: totp::encode_secret(&secret),
        otpauth_uri: uri,
        qr_svg,
        recovery_codes: codes,
    })
}

/// Move the flow's pending factor onto the user (same AAD, so no re-encryption is needed).
async fn activate_factor(
    tx: &mut sqlx::PgConnection,
    flow: &Flow,
    user: &AuthUser,
    step: i64,
    password_hash: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let (Some(ciphertext), Some(nonce), Some(hashes)) = (
        &flow.pending_totp_ciphertext,
        &flow.pending_totp_nonce,
        &flow.pending_recovery_hashes,
    ) else {
        return Err(ApiError::InvalidCredentials);
    };
    sqlx::query(
        "UPDATE users SET totp_secret_ciphertext = $2, totp_secret_nonce = $3, totp_key_version = $4, \
           totp_enrolled_at = $5, totp_last_step = $6, updated_at = $5, \
           password_hash = coalesce($7, password_hash), \
           status = CASE WHEN $7::text IS NULL THEN status ELSE 'active' END, \
           activated_at = CASE WHEN $7::text IS NULL THEN activated_at ELSE $5 END \
         WHERE id = $1",
    )
    .bind(user.id)
    .bind(ciphertext)
    .bind(nonce)
    .bind(KEY_VERSION)
    .bind(now)
    .bind(step)
    .bind(password_hash)
    .execute(&mut *tx)
    .await?;
    replace_recovery_codes(tx, user, hashes, now).await?;
    consume_flow(tx, flow.id, now).await?;
    Ok(())
}

/// Verify the authenticator code against the pending secret.
pub async fn verify(
    state: &AppState,
    ctx: &RequestContext,
    flow_token: &str,
    code: &str,
) -> Result<NextStep, ApiError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::validation("code", "must be 6 digits"));
    }
    let flow_ref: FlowRef = lookup_flow(&state.db, flow_token).await?;
    let now: OffsetDateTime = state.clock.now();
    let (mut tx, flow, user) = open(state, ctx, &flow_ref, ENROLLMENT, now).await?;
    let (Some(ciphertext), Some(nonce)) = (&flow.pending_totp_ciphertext, &flow.pending_totp_nonce)
    else {
        tx.rollback().await?;
        return Err(ApiError::InvalidCredentials);
    };
    let secret: SecretSlice<u8> = state
        .secrets
        .open(ciphertext, nonce, KEY_VERSION, &totp_aad(user.id))
        .map_err(|e| ApiError::Internal(format!("pending TOTP secret: {e}")))?;
    let step: Option<i64> = totp::verify(secret.expose_secret(), code, now.unix_timestamp())
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let Some(step) = step else {
        record_flow_failure(&mut tx, &flow, now).await?;
        chain::append(
            &mut tx,
            now,
            user_event(
                &user,
                SecurityAction::TotpVerificationFailed,
                Outcome::Failure,
                ctx,
            )
            .details(
                Details::new()
                    .text("reason", "invalid_code")
                    .text("flow", flow.purpose.as_str())
                    .int("attempt", i64::from(flow.failed_attempts) + 1),
            ),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    };

    let next: &'static str = match flow.purpose {
        FlowPurpose::Onboarding => {
            sqlx::query("UPDATE auth_flows SET totp_verified_step = $2 WHERE id = $1")
                .bind(flow.id)
                .bind(step)
                .execute(&mut *tx)
                .await?;
            "set_password"
        }
        FlowPurpose::MfaEnrollment => {
            activate_factor(&mut tx, &flow, &user, step, None, now).await?;
            chain::append(
                &mut tx,
                now,
                user_event(&user, SecurityAction::TotpEnrolled, Outcome::Success, ctx)
                    .details(Details::new().text("flow", "mfa_enrollment")),
            )
            .await?;
            "login"
        }
        FlowPurpose::LoginMfa => return Err(ApiError::InvalidCredentials),
    };
    tx.commit().await?;
    Ok(NextStep { next_step: next })
}

/// Set the permanent password (onboarding only, after TOTP verification) and activate.
pub async fn set_password(
    state: &AppState,
    ctx: &RequestContext,
    flow_token: &str,
    new_password: &SecretString,
    confirm_password: &SecretString,
) -> Result<NextStep, ApiError> {
    let flow_ref: FlowRef = lookup_flow(&state.db, flow_token).await?;
    let now: OffsetDateTime = state.clock.now();

    // Validate against the account before spending time on hashing.
    let username: String = {
        let (tx, flow, user) = open(state, ctx, &flow_ref, &[FlowPurpose::Onboarding], now).await?;
        tx.commit().await?;
        if flow.totp_verified_step.is_none() {
            return Err(ApiError::InvalidCredentials);
        }
        user.username
    };
    let problems: Vec<FieldError> = validate_new_password(
        new_password.expose_secret(),
        confirm_password.expose_secret(),
        &username,
    )
    .into_iter()
    .map(|(field, message)| FieldError::new(field, message))
    .collect();
    if !problems.is_empty() {
        return Err(ApiError::Validation(problems));
    }
    let hash: String = state
        .passwords
        .hash(new_password)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    let (mut tx, flow, user) = open(state, ctx, &flow_ref, &[FlowPurpose::Onboarding], now).await?;
    let Some(step) = flow.totp_verified_step else {
        tx.rollback().await?;
        return Err(ApiError::InvalidCredentials);
    };
    activate_factor(&mut tx, &flow, &user, step, Some(&hash), now).await?;
    chain::append_all(
        &mut tx,
        now,
        &[
            user_event(&user, SecurityAction::TotpEnrolled, Outcome::Success, ctx)
                .details(Details::new().text("flow", "onboarding")),
            user_event(&user, SecurityAction::UserActivated, Outcome::Success, ctx),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(NextStep { next_step: "login" })
}
