//! Key provider for data encrypted at rest by the connector subsystem (customer database
//! credentials and data-operation specifications).
//!
//! `KeyProvider` is the boundary a future KMS / HSM implementation replaces. The local
//! implementation holds a single AES-256-GCM key from `CONNECTOR_CREDENTIALS_KEY` (the `.env`
//! file, outside Git). Every ciphertext records the key version that produced it, so keys can
//! be rotated by adding a version and re-encrypting.

use std::collections::HashMap;

use secrecy::{SecretSlice, SecretString};

use super::secret_box::{Sealed, SecretBox, SecretBoxError};

/// Domain prefixes for associated data: a ciphertext of one kind can never be opened as another.
pub const CREDENTIAL_DOMAIN: &[u8] = b"stacknerve.connector.credential.v1";
pub const OPERATION_SPEC_DOMAIN: &[u8] = b"stacknerve.data_operation.spec.v1";

pub trait KeyProvider: Send + Sync + std::fmt::Debug {
    /// Encrypt with the current key.
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, SecretBoxError>;
    /// Decrypt with the key that produced the ciphertext.
    fn open(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        key_version: i16,
        aad: &[u8],
    ) -> Result<SecretSlice<u8>, SecretBoxError>;
}

/// Local development key provider (one current key, addressable by version).
pub struct LocalKeyProvider {
    current: i16,
    keys: HashMap<i16, SecretBox>,
}

impl std::fmt::Debug for LocalKeyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LocalKeyProvider(current={}, [REDACTED])", self.current)
    }
}

impl LocalKeyProvider {
    pub fn from_base64(key: &SecretString) -> Result<Self, SecretBoxError> {
        let current: i16 = 1;
        Ok(Self {
            current,
            keys: HashMap::from([(current, SecretBox::from_base64(key)?)]),
        })
    }
}

impl KeyProvider for LocalKeyProvider {
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, SecretBoxError> {
        let key: &SecretBox = self
            .keys
            .get(&self.current)
            .ok_or(SecretBoxError::KeyVersion(self.current))?;
        let mut sealed: Sealed = key.seal(plaintext, aad)?;
        sealed.key_version = self.current;
        Ok(sealed)
    }

    fn open(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        key_version: i16,
        aad: &[u8],
    ) -> Result<SecretSlice<u8>, SecretBoxError> {
        self.keys
            .get(&key_version)
            .ok_or(SecretBoxError::KeyVersion(key_version))?
            .decrypt(ciphertext, nonce, aad)
    }
}

/// Associated data: domain, then each part length-prefixed.
pub fn aad(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(domain.len() + parts.len() * 20);
    out.extend_from_slice(domain);
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE64;
    use secrecy::ExposeSecret;

    #[test]
    fn versions_and_domains_are_bound() {
        let keys =
            LocalKeyProvider::from_base64(&SecretString::from(BASE64.encode(&[9u8; 32]))).unwrap();
        let ad = aad(CREDENTIAL_DOMAIN, &[b"profile", &1_i32.to_be_bytes()]);
        let sealed = keys.seal(b"db-password", &ad).unwrap();
        assert_eq!(sealed.key_version, 1);
        let opened = keys
            .open(&sealed.ciphertext, &sealed.nonce, 1, &ad)
            .unwrap();
        assert_eq!(opened.expose_secret(), b"db-password");
        let other = aad(OPERATION_SPEC_DOMAIN, &[b"profile", &1_i32.to_be_bytes()]);
        assert!(
            keys.open(&sealed.ciphertext, &sealed.nonce, 1, &other)
                .is_err()
        );
        let next_version = aad(CREDENTIAL_DOMAIN, &[b"profile", &2_i32.to_be_bytes()]);
        assert!(
            keys.open(&sealed.ciphertext, &sealed.nonce, 1, &next_version)
                .is_err()
        );
        assert!(
            keys.open(&sealed.ciphertext, &sealed.nonce, 2, &ad)
                .is_err()
        );
        assert!(!format!("{keys:?}").contains('9'));
    }
}
