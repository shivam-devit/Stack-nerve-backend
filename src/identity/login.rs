//! Login: step 1 (username + password) and step 2 (TOTP or recovery code -> session).

use secrecy::{ExposeSecret, SecretSlice, SecretString};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::session::{self, AuthenticatedSession, IssuedSession};
use super::throttle::{self, Buckets};
use super::{
    AuthUser, FlowPurpose, NewFlow, UserStatus, consume_flow, create_flow, load_auth_user,
    lock_flow, lookup_flow, normalize_username, record_flow_failure, recovery_hash, totp_aad,
    user_event,
};
use crate::audit::{Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, chain};
use crate::db::{self, DbScope};
use crate::error::{ApiError, FieldError};
use crate::security::totp;
use crate::state::AppState;

const MAX_USERNAME_INPUT: usize = 64;
const MAX_PASSWORD_INPUT: usize = 256;

#[derive(Debug, Serialize)]
pub struct FlowStep {
    pub next_step: &'static str,
    pub flow_token: String,
    #[serde(with = "time::serde::rfc3339")]
    pub flow_expires_at: OffsetDateTime,
}

impl FlowStep {
    fn from_flow(flow: NewFlow, purpose: FlowPurpose) -> Self {
        Self {
            next_step: match purpose {
                FlowPurpose::LoginMfa => "totp",
                FlowPurpose::Onboarding | FlowPurpose::MfaEnrollment => "totp_enrollment",
            },
            flow_token: flow.token.value,
            flow_expires_at: flow.expires_at,
        }
    }
}

/// Which stored hash the presented password was checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Credential {
    Permanent,
    Temporary,
}

fn candidate(user: &AuthUser, now: OffsetDateTime) -> Result<(Credential, &str), &'static str> {
    match user.status {
        UserStatus::Active => user
            .password_hash
            .as_deref()
            .map(|h| (Credential::Permanent, h))
            .ok_or("account_not_active"),
        UserStatus::PendingActivation => {
            match (&user.temp_password_hash, user.temp_password_expires_at) {
                (Some(hash), Some(expires)) if expires > now => {
                    Ok((Credential::Temporary, hash.as_str()))
                }
                (Some(_), Some(_)) => Err("temporary_password_expired"),
                _ => Err("temporary_password_used"),
            }
        }
        UserStatus::Suspended | UserStatus::Revoked => Err("account_not_active"),
    }
}

/// Step 1. Never creates a session; returns a short-lived flow token for the next step.
pub async fn login(
    state: &AppState,
    ctx: &RequestContext,
    username_input: &str,
    password: &SecretString,
) -> Result<FlowStep, ApiError> {
    let mut problems: Vec<FieldError> = Vec::new();
    if username_input.trim().is_empty() || username_input.len() > MAX_USERNAME_INPUT {
        problems.push(FieldError::new(
            "username",
            "required, at most 64 characters",
        ));
    }
    let password_len: usize = password.expose_secret().len();
    if password_len == 0 || password_len > MAX_PASSWORD_INPUT {
        problems.push(FieldError::new(
            "password",
            "required, at most 256 characters",
        ));
    }
    if !problems.is_empty() {
        return Err(ApiError::Validation(problems));
    }
    // A syntactically impossible username is treated exactly like an unknown one.
    let username: Option<String> = normalize_username(username_input).ok();
    let buckets: Buckets =
        Buckets::new(username.as_deref().unwrap_or(username_input), ctx.source_ip);
    let now: OffsetDateTime = state.clock.now();

    // 1. Identify the account (narrow definer lookup) and check throttling.
    let mut tx = db::begin(&state.db, DbScope::anonymous()).await?;
    let ids: Option<(Uuid, Option<Uuid>)> = match &username {
        Some(name) => {
            sqlx::query_as("SELECT user_id, organization_id FROM auth_lookup_user($1)")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?
        }
        None => None,
    };
    let retry_after: Option<u64> = throttle::retry_after(&mut tx, &buckets, now).await?;
    tx.commit().await?;

    let scope: DbScope = match ids {
        Some((user_id, organization)) => DbScope::tenant(user_id, organization),
        None => DbScope::anonymous(),
    };
    let stream: Option<Uuid> = ids.and_then(|(_, org)| org);

    if let Some(retry_after_secs) = retry_after {
        let mut tx = db::begin(&state.db, scope).await?;
        let mut event =
            NewSecurityEvent::new(SecurityAction::LoginThrottled, Outcome::Denied, stream)
                .context(ctx);
        if let Some((user_id, _)) = ids {
            event = event.target(crate::audit::TargetType::User, user_id);
        }
        chain::append(&mut tx, now, event).await?;
        tx.commit().await?;
        return Err(ApiError::TooManyAttempts { retry_after_secs });
    }

    // 2. Load the account and verify the password outside any transaction (Argon2 is slow).
    let user: Option<AuthUser> = match ids {
        Some((user_id, _)) => {
            let mut tx = db::begin(&state.db, scope).await?;
            let user = load_auth_user(&mut tx, user_id, false).await?;
            tx.commit().await?;
            user
        }
        None => None,
    };
    let checked: Result<(Credential, String), &'static str> = match &user {
        Some(user) => candidate(user, now).map(|(kind, hash)| (kind, hash.to_owned())),
        None => Err("unknown_user"),
    };
    let phc: Option<&str> = checked.as_ref().ok().map(|(_, hash)| hash.as_str());
    let matched: bool = state
        .passwords
        .verify(password, phc)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    // 3. Record the outcome.
    let mut tx = db::begin(&state.db, scope).await?;
    let (user, (credential, verified_hash)) = match (user, checked, matched) {
        (Some(user), Ok(checked), true) => (user, checked),
        (user, checked, _) => {
            let reason: &'static str = match checked {
                Err(reason) => reason,
                Ok(_) => "invalid_password",
            };
            throttle::record_failure(&mut tx, &buckets, now).await?;
            let mut event =
                NewSecurityEvent::new(SecurityAction::LoginFailed, Outcome::Failure, stream)
                    .context(ctx)
                    .details(Details::new().text("reason", reason));
            if let Some(user) = &user {
                event = event.target(crate::audit::TargetType::User, user.id);
            }
            chain::append(&mut tx, now, event).await?;
            tx.commit().await?;
            return Err(ApiError::InvalidCredentials);
        }
    };

    if !user.ip_allowed(ctx.source_ip) {
        chain::append(
            &mut tx,
            now,
            user_event(&user, SecurityAction::IpDenied, Outcome::Denied, ctx)
                .details(Details::new().text("stage", "login")),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    }

    // Re-read under lock: the credential must be unchanged since it was verified
    // (a temporary password can be consumed only once, even by concurrent requests).
    let locked: AuthUser = load_auth_user(&mut tx, user.id, true)
        .await?
        .ok_or(ApiError::InvalidCredentials)?;
    let still_valid: bool = locked.status == user.status
        && match credential {
            Credential::Permanent => {
                locked.password_hash.as_deref() == Some(verified_hash.as_str())
            }
            Credential::Temporary => {
                locked.temp_password_hash.as_deref() == Some(verified_hash.as_str())
            }
        };
    if !still_valid {
        tx.rollback().await?;
        return Err(ApiError::InvalidCredentials);
    }

    let purpose: FlowPurpose = match credential {
        Credential::Temporary => {
            sqlx::query(
                "UPDATE users SET temp_password_hash = NULL, temp_password_expires_at = NULL, updated_at = $2 WHERE id = $1",
            )
            .bind(locked.id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            FlowPurpose::Onboarding
        }
        Credential::Permanent if locked.totp_enrolled_at.is_some() => FlowPurpose::LoginMfa,
        Credential::Permanent => FlowPurpose::MfaEnrollment,
    };
    let flow: NewFlow = create_flow(&mut tx, &locked, purpose, ctx.source_ip, now).await?;
    chain::append(
        &mut tx,
        now,
        user_event(
            &locked,
            SecurityAction::LoginPasswordVerified,
            Outcome::Success,
            ctx,
        )
        .details(Details::new().text("next_step", purpose.as_str())),
    )
    .await?;
    tx.commit().await?;
    Ok(FlowStep::from_flow(flow, purpose))
}

/// Second factor presented at login.
#[derive(Debug)]
pub enum SecondFactor {
    Totp(String),
    RecoveryCode(SecretString),
}

/// Step 2: verify the second factor and issue a session.
pub async fn login_totp(
    state: &AppState,
    ctx: &RequestContext,
    flow_token: &str,
    factor: &SecondFactor,
) -> Result<(IssuedSession, AuthenticatedSession), ApiError> {
    let flow_ref = lookup_flow(&state.db, flow_token).await?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(flow_ref.user_id, flow_ref.organization_id),
    )
    .await?;
    let flow = lock_flow(&mut tx, &flow_ref, &[FlowPurpose::LoginMfa], now).await?;
    let user: AuthUser = load_auth_user(&mut tx, flow_ref.user_id, true)
        .await?
        .ok_or(ApiError::InvalidCredentials)?;
    if user.status != UserStatus::Active {
        consume_flow(&mut tx, flow.id, now).await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    }
    if !user.ip_allowed(ctx.source_ip) {
        chain::append(
            &mut tx,
            now,
            user_event(&user, SecurityAction::IpDenied, Outcome::Denied, ctx)
                .details(Details::new().text("stage", "totp")),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    }

    let failure: Option<(SecurityAction, &'static str)> = match factor {
        SecondFactor::Totp(code) => {
            let (Some(ciphertext), Some(nonce), Some(version)) = (
                &user.totp_secret_ciphertext,
                &user.totp_secret_nonce,
                user.totp_key_version,
            ) else {
                return Err(ApiError::InvalidCredentials);
            };
            let secret: SecretSlice<u8> = state
                .secrets
                .open(ciphertext, nonce, version, &totp_aad(user.id))
                .map_err(|e| ApiError::Internal(format!("TOTP secret: {e}")))?;
            match totp::verify(secret.expose_secret(), code, now.unix_timestamp())
                .map_err(|e| ApiError::Internal(e.to_string()))?
            {
                None => Some((SecurityAction::TotpVerificationFailed, "invalid_code")),
                Some(step) => {
                    // Atomic replay protection: each time step is accepted at most once.
                    let accepted = sqlx::query(
                        "UPDATE users SET totp_last_step = $2 WHERE id = $1 \
                           AND (totp_last_step IS NULL OR totp_last_step < $2)",
                    )
                    .bind(user.id)
                    .bind(step)
                    .execute(&mut *tx)
                    .await?;
                    if accepted.rows_affected() == 1 {
                        None
                    } else {
                        Some((SecurityAction::TotpReplayRejected, "code_already_used"))
                    }
                }
            }
        }
        SecondFactor::RecoveryCode(code) => {
            let hash: [u8; 32] = recovery_hash(user.id, code.expose_secret());
            let used = sqlx::query(
                "UPDATE recovery_codes SET used_at = $3 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
            )
            .bind(user.id)
            .bind(hash.as_slice())
            .bind(now)
            .execute(&mut *tx)
            .await?;
            if used.rows_affected() == 1 {
                let remaining: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL",
                )
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
                chain::append(
                    &mut tx,
                    now,
                    user_event(
                        &user,
                        SecurityAction::RecoveryCodeUsed,
                        Outcome::Success,
                        ctx,
                    )
                    .details(Details::new().int("remaining", remaining)),
                )
                .await?;
                None
            } else {
                Some((
                    SecurityAction::TotpVerificationFailed,
                    "invalid_recovery_code",
                ))
            }
        }
    };

    if let Some((action, reason)) = failure {
        record_flow_failure(&mut tx, &flow, now).await?;
        throttle::record_failure(&mut tx, &Buckets::new(&user.username, ctx.source_ip), now)
            .await?;
        chain::append(
            &mut tx,
            now,
            user_event(&user, action, Outcome::Failure, ctx).details(
                Details::new()
                    .text("reason", reason)
                    .int("attempt", i64::from(flow.failed_attempts) + 1),
            ),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::InvalidCredentials);
    }

    consume_flow(&mut tx, flow.id, now).await?;
    throttle::clear_user(&mut tx, &Buckets::new(&user.username, ctx.source_ip)).await?;
    let mut events: Vec<NewSecurityEvent> = vec![user_event(
        &user,
        SecurityAction::LoginSucceeded,
        Outcome::Success,
        ctx,
    )];
    let issued: IssuedSession = session::create(&mut tx, &user, ctx, now, &mut events).await?;
    chain::append_all(&mut tx, now, &events).await?;
    tx.commit().await?;

    let current: AuthenticatedSession =
        session::authenticate(state, &issued.token.value, ctx).await?;
    Ok((issued, current))
}
