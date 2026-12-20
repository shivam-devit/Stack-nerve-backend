//! One-time Platform Super Admin bootstrap (local operator command, never an HTTP endpoint).
//!
//! Runs with the migration (owner) role: the runtime role cannot create platform users or
//! read/write bootstrap state (RLS). The command creates the Super Admin in
//! `pending_activation` with a random single-use temporary password, printed once. The account
//! becomes active only after TOTP enrollment and a permanent password (normal onboarding).
//! The singleton `platform_bootstrap` row makes the command refuse to run again; `--reissue`
//! only replaces the temporary password while the Super Admin has never been activated.

use secrecy::SecretString;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{TEMP_PASSWORD_TTL, consume_open_flows, normalize_username, validate_display_name};
use crate::audit::{Details, NewSecurityEvent, Outcome, SecurityAction, TargetType, chain};
use crate::clock::Clock;
use crate::db::{self, DbScope};
use crate::security::password::PasswordHasher;
use crate::security::token;

#[derive(Debug, thiserror::Error)]
pub enum BootstrapAdminError {
    #[error(
        "the platform has already been bootstrapped; use --reissue while the Super Admin is not yet activated"
    )]
    AlreadyBootstrapped,
    #[error("the platform has not been bootstrapped yet")]
    NotBootstrapped,
    #[error(
        "the Super Admin has already activated the account; the temporary password cannot be reissued"
    )]
    AlreadyActivated,
    #[error("username is already taken")]
    UsernameTaken,
    #[error("invalid {field}: {message}")]
    Invalid { field: String, message: String },
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("failed to generate or hash the temporary password")]
    Credential,
}

/// Printed once by the CLI. `Debug` is redacted.
pub struct BootstrapCredential {
    pub user_id: Uuid,
    pub username: String,
    pub temporary_password: SecretString,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for BootstrapCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapCredential")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("temporary_password", &"[REDACTED]")
            .finish()
    }
}

async fn new_temporary(
    hasher: &PasswordHasher,
) -> Result<(SecretString, String), BootstrapAdminError> {
    let password: SecretString = SecretString::from(
        token::temporary_password().map_err(|_| BootstrapAdminError::Credential)?,
    );
    let hash: String = hasher
        .hash(&password)
        .await
        .map_err(|_| BootstrapAdminError::Credential)?;
    Ok((password, hash))
}

/// Create the first Super Admin. `owner_pool` must use the migration (owner) role.
pub async fn bootstrap_super_admin(
    owner_pool: &PgPool,
    hasher: &PasswordHasher,
    clock: &dyn Clock,
    username: &str,
    display_name: &str,
) -> Result<BootstrapCredential, BootstrapAdminError> {
    let username: String =
        normalize_username(username).map_err(|e| BootstrapAdminError::Invalid {
            field: e.field,
            message: e.message,
        })?;
    let display_name: String =
        validate_display_name(display_name, "display-name").map_err(|e| {
            BootstrapAdminError::Invalid {
                field: e.field,
                message: e.message,
            }
        })?;
    let (password, hash) = new_temporary(hasher).await?;
    let now: OffsetDateTime = clock.now();
    let expires_at: OffsetDateTime = now + TEMP_PASSWORD_TTL;
    let user_id: Uuid = Uuid::now_v7();

    let mut tx = db::begin(owner_pool, DbScope::anonymous()).await?;
    // Serialize concurrent bootstrap attempts; the singleton key is the final guard.
    sqlx::query("LOCK TABLE platform_bootstrap IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_bootstrap)")
        .fetch_one(&mut *tx)
        .await?;
    if exists {
        return Err(BootstrapAdminError::AlreadyBootstrapped);
    }
    let inserted = sqlx::query(
        "INSERT INTO users (id, organization_id, username, display_name, role, status, temp_password_hash, \
           temp_password_expires_at, created_at, updated_at) \
         VALUES ($1, NULL, $2, $3, 'PLATFORM_SUPER_ADMIN', 'pending_activation', $4, $5, $6, $6)",
    )
    .bind(user_id)
    .bind(&username)
    .bind(&display_name)
    .bind(&hash)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        if db::constraint(&error) == Some("users_username_key") {
            return Err(BootstrapAdminError::UsernameTaken);
        }
        return Err(error.into());
    }
    sqlx::query("INSERT INTO platform_bootstrap (singleton, super_admin_id, completed_at) VALUES (true, $1, $2)")
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(SecurityAction::BootstrapCompleted, Outcome::Success, None)
            .target(TargetType::User, user_id)
            .details(Details::new().text("channel", "local_cli")),
    )
    .await?;
    tx.commit().await?;
    Ok(BootstrapCredential {
        user_id,
        username,
        temporary_password: password,
        expires_at,
    })
}

/// Replace the temporary password of a Super Admin that has never been activated.
pub async fn reissue_super_admin_credential(
    owner_pool: &PgPool,
    hasher: &PasswordHasher,
    clock: &dyn Clock,
) -> Result<BootstrapCredential, BootstrapAdminError> {
    let (password, hash) = new_temporary(hasher).await?;
    let now: OffsetDateTime = clock.now();
    let expires_at: OffsetDateTime = now + TEMP_PASSWORD_TTL;

    let mut tx = db::begin(owner_pool, DbScope::anonymous()).await?;
    let row = sqlx::query(
        "SELECT u.id, u.username, u.status FROM platform_bootstrap b JOIN users u ON u.id = b.super_admin_id FOR UPDATE OF u",
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(BootstrapAdminError::NotBootstrapped)?;
    let user_id: Uuid = row.try_get("id")?;
    let username: String = row.try_get("username")?;
    let status: String = row.try_get("status")?;
    if status != "pending_activation" {
        return Err(BootstrapAdminError::AlreadyActivated);
    }
    sqlx::query(
        "UPDATE users SET temp_password_hash = $2, temp_password_expires_at = $3, totp_secret_ciphertext = NULL, \
           totp_secret_nonce = NULL, totp_key_version = NULL, totp_enrolled_at = NULL, updated_at = $4 WHERE id = $1",
    )
    .bind(user_id)
    .bind(&hash)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    consume_open_flows(&mut tx, user_id, now).await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::BootstrapCredentialReissued,
            Outcome::Success,
            None,
        )
        .target(TargetType::User, user_id)
        .details(Details::new().text("channel", "local_cli")),
    )
    .await?;
    tx.commit().await?;
    Ok(BootstrapCredential {
        user_id,
        username,
        temporary_password: password,
        expires_at,
    })
}
