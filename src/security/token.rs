//! Opaque random tokens, generated secrets and SHA-256 hashing.

use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};

use super::RandomError;

/// Unambiguous alphabet for human-typed secrets (no 0/O, 1/l/I).
const HUMAN_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn random_bytes<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut bytes: [u8; N] = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| RandomError)?;
    Ok(bytes)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A bearer token: the value goes to the client once; only the hash is stored.
pub struct OpaqueToken {
    pub value: String,
    pub hash: [u8; 32],
}

impl std::fmt::Debug for OpaqueToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpaqueToken([REDACTED])")
    }
}

/// 256-bit random token, base64url encoded.
pub fn new_token() -> Result<OpaqueToken, RandomError> {
    let bytes: [u8; 32] = random_bytes()?;
    let value: String = BASE64URL_NOPAD.encode(&bytes);
    let hash: [u8; 32] = hash_token(&value);
    Ok(OpaqueToken { value, hash })
}

pub fn hash_token(value: &str) -> [u8; 32] {
    sha256(value.as_bytes())
}

/// Uniformly random string over `alphabet` (rejection sampling, no modulo bias).
fn random_string(alphabet: &[u8], len: usize) -> Result<String, RandomError> {
    let limit: usize = 256 - (256 % alphabet.len());
    let mut out: String = String::with_capacity(len);
    while out.len() < len {
        let batch: [u8; 64] = random_bytes()?;
        for byte in batch {
            let value: usize = usize::from(byte);
            if value < limit {
                out.push(char::from(alphabet[value % alphabet.len()]));
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Temporary password: 20 characters (~116 bits) from an unambiguous alphabet.
pub fn temporary_password() -> Result<String, RandomError> {
    random_string(HUMAN_ALPHABET, 20)
}

/// One-time recovery code formatted `XXXXX-XXXXX` (50 bits).
pub fn recovery_code() -> Result<String, RandomError> {
    let raw: String = random_string(RECOVERY_ALPHABET, 10)?;
    Ok(format!("{}-{}", &raw[..5], &raw[5..]))
}

/// Normalize user-entered recovery codes (case, spaces, dashes) before hashing.
pub fn normalize_recovery_code(input: &str) -> String {
    let compact: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if compact.len() == 10 {
        format!("{}-{}", &compact[..5], &compact[5..])
    } else {
        compact
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn tokens_are_unique_and_hash_matches() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_ne!(a.value, b.value);
        assert_eq!(a.value.len(), 43);
        assert_eq!(hash_token(&a.value), a.hash);
        assert!(!format!("{a:?}").contains(&a.value));
    }

    #[test]
    fn generated_secrets_use_expected_alphabets() {
        let password = temporary_password().unwrap();
        assert_eq!(password.chars().count(), 20);
        assert!(password.bytes().all(|b| HUMAN_ALPHABET.contains(&b)));

        let codes: HashSet<String> = (0..50).map(|_| recovery_code().unwrap()).collect();
        assert_eq!(codes.len(), 50);
        for code in &codes {
            assert_eq!(code.len(), 11);
            assert_eq!(
                &normalize_recovery_code(&code.to_lowercase().replace('-', " ")),
                code
            );
        }
    }
}
