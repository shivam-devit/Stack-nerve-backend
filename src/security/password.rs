//! Argon2id password hashing with bounded concurrency.
//!
//! Parameters follow the OWASP minimum for Argon2id (m = 19 MiB, t = 2, p = 1); they must be
//! benchmarked on the deployment hardware before production use. Hashing runs on the blocking
//! thread pool, limited by a semaphore so login bursts cannot exhaust CPU or memory.

use std::sync::Arc;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Semaphore;

pub const ARGON2_M_COST_KIB: u32 = 19 * 1024;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_CHARS: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("password hashing failed")]
    Hash,
    #[error("password hashing task failed")]
    Task,
}

#[derive(Clone)]
pub struct PasswordHasher {
    permits: Arc<Semaphore>,
    /// Hash verified for unknown users so response time does not reveal account existence.
    dummy_hash: Arc<str>,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHasher")
            .field("available_permits", &self.permits.available_permits())
            .finish_non_exhaustive()
    }
}

fn argon2() -> Result<Argon2<'static>, PasswordError> {
    let params: Params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|_| PasswordError::Hash)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn hash_blocking(password: &[u8]) -> Result<String, PasswordError> {
    let hash: PasswordHash = argon2()?
        .hash_password(password)
        .map_err(|_| PasswordError::Hash)?;
    Ok(hash.to_string())
}

fn verify_blocking(password: &[u8], phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    // Parameters come from the stored PHC string, so older hashes stay verifiable.
    Argon2::default().verify_password(password, &parsed).is_ok()
}

impl PasswordHasher {
    pub fn new(max_concurrency: usize) -> Result<Self, PasswordError> {
        let dummy: String = hash_blocking(b"stacknerve-dummy-password-for-timing")?;
        Ok(Self {
            permits: Arc::new(Semaphore::new(max_concurrency.max(1))),
            dummy_hash: Arc::from(dummy),
        })
    }

    pub async fn hash(&self, password: &SecretString) -> Result<String, PasswordError> {
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| PasswordError::Task)?;
        let password: SecretString = password.clone();
        tokio::task::spawn_blocking(move || hash_blocking(password.expose_secret().as_bytes()))
            .await
            .map_err(|_| PasswordError::Task)?
    }

    /// Verify `password` against `phc`. With `None` a dummy hash is verified (constant work)
    /// and `false` is returned.
    pub async fn verify(
        &self,
        password: &SecretString,
        phc: Option<&str>,
    ) -> Result<bool, PasswordError> {
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| PasswordError::Task)?;
        let password: SecretString = password.clone();
        let (target, real): (Arc<str>, bool) = match phc {
            Some(phc) => (Arc::from(phc), true),
            None => (Arc::clone(&self.dummy_hash), false),
        };
        let matched: bool = tokio::task::spawn_blocking(move || {
            verify_blocking(password.expose_secret().as_bytes(), &target)
        })
        .await
        .map_err(|_| PasswordError::Task)?;
        Ok(real && matched)
    }
}

/// Validation problem for a proposed permanent password: `(field, message)`.
pub fn validate_new_password(
    password: &str,
    confirm: &str,
    username: &str,
) -> Vec<(&'static str, &'static str)> {
    let mut problems: Vec<(&'static str, &'static str)> = Vec::new();
    let chars: usize = password.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        problems.push(("new_password", "must be at least 12 characters"));
    }
    if chars > MAX_PASSWORD_CHARS {
        problems.push(("new_password", "must be at most 128 characters"));
    }
    if password.chars().any(char::is_control) {
        problems.push(("new_password", "must not contain control characters"));
    }
    if !username.is_empty() && password.to_lowercase().contains(&username.to_lowercase()) {
        problems.push(("new_password", "must not contain the username"));
    }
    if password != confirm {
        problems.push(("confirm_password", "does not match new_password"));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_with_argon2id_owasp_parameters_and_verifies() {
        let hasher = PasswordHasher::new(2).unwrap();
        let password = SecretString::from("correct horse battery staple");
        let phc = hasher.hash(&password).await.unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert!(hasher.verify(&password, Some(&phc)).await.unwrap());
        assert!(
            !hasher
                .verify(&SecretString::from("wrong"), Some(&phc))
                .await
                .unwrap()
        );
        assert!(!hasher.verify(&password, None).await.unwrap());
        assert!(
            !hasher
                .verify(&password, Some("not-a-phc-string"))
                .await
                .unwrap()
        );
    }

    #[test]
    fn password_policy() {
        assert!(
            validate_new_password("a-long-enough-pass", "a-long-enough-pass", "dev1").is_empty()
        );
        assert_eq!(validate_new_password("short", "short", "dev1").len(), 1);
        assert_eq!(
            validate_new_password("dev1-is-my-password", "dev1-is-my-password", "dev1").len(),
            1
        );
        assert_eq!(
            validate_new_password("a-long-enough-pass", "different", "dev1").len(),
            1
        );
    }
}
